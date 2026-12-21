# 005 — Persistência, histórico e relatórios

Status: rascunho para aprovação · Versão do documento: 0.1 · Data: 2026-12-21

## 1. Diretório de dados

Resolução em [007](007-security-and-limits.md) §6. Estrutura lógica:

```
<home>/
  nethr.db          # SQLite (histórico)
  rules/
    active.json     # ponteiro para o conjunto ativo de regras
    sets/<digest>/  # conjuntos de regras versionados (Fase 2)
  logs/             # opcional; logs padrão vão para stderr
```

Relatórios renderizados não são gravados por padrão. `--output` grava no
caminho escolhido pelo usuário, atomicamente. Não há cache de amostras.

## 2. SQLite

- `rusqlite` com feature `bundled` (SQLite compilado junto; sem dependência de
  biblioteca do sistema). Ver ADR-0006.
- PRAGMAs de conexão: `foreign_keys = ON`, `journal_mode = WAL`,
  `synchronous = NORMAL`, `busy_timeout = 5000`.
- Uma conexão por processo de escrita; MCP serializa escritas e respeita o
  `busy_timeout`. Leituras no MCP podem abrir conexão própria em modo leitura.
- Migrações: `PRAGMA user_version` inteiro, aplicadas em transação. Banco com
  versão maior que a suportada pelo binário → `E_STORAGE` com mensagem
  clara; nunca "downgrade" silencioso.
- Escrita de uma análise (análise + findings + checks) em uma única transação.
  Falha → rollback; nenhuma análise parcial fica visível.
- Nenhum byte da amostra é armazenado. Apenas metadados, findings, evidências
  limitadas e indicadores (dados derivados). O caminho de entrada original é
  armazenado para rastreabilidade local; `--no-store` evita persistência.

### 2.1 Schema v1

Fonte de verdade por análise: o relatório canônico (modelo tipado da spec 002:
amostra, veredicto, findings, indicadores, cobertura) serializado uma única
vez em `analyses.report_json`. As demais colunas são índices derivados para
consulta/histórico, nunca uma segunda fonte de verdade; um teste verifica que
elas correspondem ao snapshot. Não há tabelas normalizadas de findings nem de
checks: busca por conteúdo usa as funções JSON do SQLite (`json_extract`)
quando necessário.

```sql
CREATE TABLE analyses (
  id                TEXT PRIMARY KEY,        -- UUID v7
  created_at        TEXT NOT NULL,           -- RFC 3339 UTC
  tool_version      TEXT NOT NULL,
  schema_version    INTEGER NOT NULL,
  policy_version    TEXT NOT NULL,
  input_path        TEXT NOT NULL,
  file_name         TEXT NOT NULL,
  size_bytes        INTEGER NOT NULL,
  format_id         TEXT NOT NULL,
  format_mime       TEXT,
  sha256            TEXT NOT NULL,
  sha1              TEXT,
  md5               TEXT,
  verdict           TEXT NOT NULL CHECK (verdict IN
                    ('clean','suspicious','malicious','unknown','inconclusive')),
  coverage_complete INTEGER NOT NULL CHECK (coverage_complete IN (0,1)),
  report_json       TEXT NOT NULL
);

CREATE INDEX idx_analyses_created_at ON analyses(created_at DESC);
CREATE INDEX idx_analyses_sha256     ON analyses(sha256);
CREATE INDEX idx_analyses_verdict    ON analyses(verdict);
CREATE INDEX idx_analyses_input_path ON analyses(input_path);

CREATE TABLE rule_sets (
  digest       TEXT PRIMARY KEY,
  rule_count   INTEGER NOT NULL,
  source       TEXT NOT NULL,
  installed_at TEXT NOT NULL,
  active       INTEGER NOT NULL DEFAULT 0
);
```

O snapshot preserva o histórico quando o renderer evolui. Um snapshot com
`schema_version` mais antigo é servido como está armazenado (ou migrado em
leitura, com teste); novos campos nunca reescrevem análises antigas. O
`analysis_id` e `created_at` ficam tanto no snapshot quanto nas colunas de
índice; `report <id>` usa o snapshot e confere consistência dos índices no
teste de ida e volta.

## 3. Histórico

- `history` lista por `created_at DESC, id DESC`; filtros opcionais por
  veredicto; `limit`/`offset` (default 20/0, máximo 200).
- `total` é a contagem após filtro, antes de paginar.
- `history` não recalcula hash nem relê a amostra.
- Um `analysis_id` ausente → `E_NOT_FOUND`.
- O histórico não é expurgado automaticamente na v0.1. Expurgo futuro exige
  spec (privacidade e espaço em disco são decisões do operador).

## 4. Relatórios

Os três formatos renderizam o mesmo modelo tipado:

### 4.1 JSON

- É o contrato de máquina (spec 003 §4). Pretty-printed por padrão; a
  formatação (espaços) não é contrato.
- Campos e tipos descritos nas specs 002/003. Ordenação determinística.
- `schema_version` inteiro no envelope; o documento de análise contém também
  `tool` e `sample`.

### 4.2 Markdown

Estrutura mínima:

1. Título: `NETHR analysis <analysis_id>`
2. Linha de veredicto: `**Verdict:** <valor>` e a frase
   `Absence of detection is not proof of safety.`
3. Tabela de amostra: arquivo, tamanho, formato, hashes (SHA-256 completo;
   SHA-1/MD5 quando calculados), ID, data, versões.
4. Cobertura: completa/incompleta, limitações, checks executados.
5. Findings ordenados: severidade, confiança, título, fonte/regra, descrição,
   evidência em bloco de código.
6. Indicadores (limitados).
7. Metadados de reprodutibilidade: política, motores, digests de regras.

Todo valor derivado da amostra é escapado: `|` em tabelas, fences de código
(dinâmicas e mais longas que qualquer sequência de backticks do conteúdo),
caracteres de controle removidos/escapados, nenhum HTML da amostra é
interpretado como HTML.

### 4.3 HTML (Fase 2)

- Documento autocontido: CSS inline em `<style>`, nenhum script, nenhuma fonte,
  imagem ou recurso externo.
- `<meta http-equiv="Content-Security-Policy" content="default-src 'none';
  style-src 'unsafe-inline'; img-src 'none'; base-uri 'none'; form-action
  'none'">`.
- Escapar `& < > " '` em todo texto derivado da amostra. Nunca inserir URL da
  amostra em `href`/`src`; renderizar como texto.
- Nenhum `on*`, `<iframe>`, `<object>`, `<script>` ou `javascript:` gerado.
- Teste de segurança com payloads em nome, strings, descrição de regra e
  metadados.
- Não abrir automaticamente no navegador.

### 4.4 Texto (CLI)

Resumo compacto conforme spec 003 §5, com sanitização de caracteres de
controle.

## 5. Escrita de arquivo

- `--output FILE`: se o arquivo existir e `--force` não for passado →
  `E_USAGE`/erro claro sem sobrescrever (código 2 ou 1; fixar em teste: usar
  `E_USAGE` exit 2).
- Escrita atômica: cria temporário no mesmo diretório, escreve, sincroniza e
  renomeia. Falha de rename limpa o temporário.
- Nunca escrever em `<home>` fora do fluxo de banco/regras. Relatórios vão
  apenas para o destino pedido.
- Caminho de saída idêntico a um caminho de entrada é permitido (a amostra já
  foi lida), mas a checagem de existência/`--force` continua valendo.

## 6. Consistência e testes

- Teste de ida e volta: relatório → banco → `report <id>` tem exatamente os
  mesmos findings (exceto formatação), veredicto e hashes.
- Teste de migração: banco v1 criado por fixture abre, consulta e não é
  reescrito; banco com `user_version` maior falha com `E_STORAGE`.
- Teste de rollback: erro simulado na gravação de findings não deixa análise
  órfã.
- Teste de citação: `jd`-like query em `input_path`/`file_name` é parâmetro
  bound, nunca concatenação SQL.
- Teste de HTML/Markdown injection com amostra contendo `<script>`, quotes,
  ANSI e fence backticks.
- Teste de determinismo: duas execuções normalizadas produzem o mesmo
  relatório (sem `analysis_id`, `created_at`, durações).
