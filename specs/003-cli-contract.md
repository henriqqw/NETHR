# 003 — Contrato da CLI, saída e códigos de saída

Status: rascunho para aprovação · Versão do documento: 0.1 · Data: 2026-12-21

Binário: `nethr`. Nome do crate: `nethr`. Idioma das mensagens, códigos e
campos JSON: inglês (identificadores técnicos). Documentação: português.

## 1. Regras gerais

- A CLI é não interativa. Nenhum comando pede confirmação no terminal.
- **stdout** contém exatamente um resultado por execução: um documento JSON em
  `--format json`, ou a renderização textual/Markdown/HTML solicitada.
- **stderr** contém diagnóstico, avisos, progresso e logs. Nunca JSON de
  resultado.
- Em `--format json`, até erros são emitidos como documento JSON em stdout
  (modelo §4) e o processo sai com código diferente de zero. Nenhum texto
  humano extra em stdout.
- Cores e barras de progresso são desativadas automaticamente quando stdout
  não é TTY ou quando `--format json` está ativo. `--no-color` força desligado.
- `--format` pode aparecer em cada subcomando; o default é `text` exceto onde
  indicado.
- Configuração segue a precedência: flag de linha de comando > variável de
  ambiente > arquivo de configuração > defaults (detalhes em
  [007](007-security-and-limits.md) §6).

## 2. Flags globais

| Flag | Efeito |
|---|---|
| `--config <FILE>` | usa o arquivo de configuração indicado em vez do padrão |
| `--home <DIR>` | sobrescreve o diretório base de dados/config (`NETHR_HOME`) |
| `--format <FORMAT>` | `json`, `text`, `markdown`, `html` conforme o comando |
| `--no-color` | desliga cores |
| `--quiet` | suprime avisos em stderr (erros continuam) |
| `--verbose` | aumenta log em stderr (equivalente a `RUST_LOG=debug`) |
| `--version` | versão do binário; com `--format json` emite `{"schema_version":"1","kind":"version","data":{...}}` |
| `--help` | ajuda do clap |

Flags globais aceitas antes ou depois do subcomando (clap `global = true`).

## 3. Comandos

### 3.1 `nethr scan`

```
nethr scan <PATH>... [OPÇÕES]
```

Alias: `nethr analyze` (mesmo comportamento, sem segundo caminho de código).

| Opção | Default | Descrição |
|---|---|---|
| `-r, --recursive` | false | desce em diretórios; sem a flag, diretório é erro `E_NOT_A_FILE` |
| `--format <text\|json\|markdown\|html>` | `text` | formato de saída (`html` disponível a partir da Fase 2; na Fase 1 é `E_USAGE`) |
| `-o, --output <FILE>` | stdout | grava a saída em arquivo (recusa sobrescrever sem `--force`) |
| `--force` | false | permite sobrescrever `--output` |
| `--engines <auto\|none\|LIST>` | `auto` | `auto`, `none`, ou lista separada por vírgula (`yara,clamav,hashlist`) |
| `--rules-dir <DIR>` | config | diretório de regras para esta execução (pode repetir) |
| `--no-store` | false | não persiste no SQLite; `analysis_id` ainda é gerado |
| `--fail-on <VERDICT>` | `never` | `never`, `malicious`, `suspicious` ou `inconclusive`; ver §3.1 |
| `--max-file-bytes <N>` | config | sobrescreve `LIM-001` |
| `--max-files <N>` | config | sobrescreve `LIM-003` (lote) |
| `--ignore-glob <PATTERN>` | — | exclui caminhos do lote; pode repetir |

Semântica:

- Um ou mais arquivos: produz `kind: "scan_result"` com `analyses[]` (sempre
  array, mesmo com um arquivo) e `summary`.
- Lote com `--recursive`: erro em arquivo individual vira `analyses[].error`
  (documento de erro embutido) e os demais seguem.
- Um caminho inexistente em invocação de arquivo único é `E_NOT_FOUND`
  (código 1). Em modo lote, o item vira erro embutido.
- `--output` usa escrita atômica (temporário no mesmo diretório + rename).
- `--no-store` sem `--output` ainda renderiza o relatório; `analysis_id` não
  será recuperável depois.
- `--engines auto`: usa YARA-X se houver regras, ClamAV se configurado e
  disponível, listas de hashes se configuradas. `--engines none`: apenas
  analisadores estáticos. Lista explícita: somente o que foi pedido; motor
  desconhecido é erro de uso (`E_USAGE`).
- `--fail-on`: valores válidos são `never` (default), `malicious`,
  `suspicious` e `inconclusive`. Outros valores → `E_USAGE`. Depois da
  análise bem-sucedida, o relatório é emitido normalmente e o exit vira `3`
  quando o veredicto agregado pertence ao conjunto do limiar:
  - `malicious` → `{malicious}`
  - `suspicious` → `{malicious, suspicious}`
  - `inconclusive` → `{malicious, suspicious, inconclusive}`
  `clean` e `unknown` nunca disparam `--fail-on`.

### 3.2 `nethr hash`

```
nethr hash <PATH>... [--recursive] [--algorithms sha256,sha1,md5]
             [--format text|json] [-o FILE] [--force] [--no-color]
```

- Algoritmos: default `sha256`; aceita qualquer subconjunto não vazio dos três.
- Streaming em chunks; respeita `LIM-001` (arquivo maior é recusado com
  `E_POLICY_MAX_FILE_BYTES`).
- Saída JSON: `kind: "hash_result"`, `items[]` com `input_path`, `file_name`,
  `size_bytes`, `hashes{...}`, `error` (quando houver).
- Diretório sem `--recursive` é `E_NOT_A_FILE`; com `--recursive`, todos os
  arquivos regulares são hasheados em ordem determinística.

### 3.3 `nethr history`

```
nethr history [--limit N] [--offset N] [--verdict V] [--format text|json]
```

- Lista análises persistidas, mais recentes primeiro, com `id`, `created_at`,
  `file_name`, `sha256`, `verdict`, `coverage_complete`.
- `--limit` default 20, máximo 200; `--offset` default 0.
- JSON: `kind: "analysis_list"` com `analyses[]`, `total`, `limit`, `offset`.

### 3.4 `nethr report`

```
nethr report <ANALYSIS_ID> [--format markdown|html|json] [-o FILE] [--force]
```

- Re-renderiza uma análise persistida sem reanalisar. Default `markdown`.
  `html` a partir da Fase 2 (na Fase 1 é `E_USAGE`).
- ID inexistente → `E_NOT_FOUND` (código 1).
- `--format json` devolve o documento `kind: "analysis"` idêntico ao relatório
  salvo (mesmos findings e veredicto), com `analysis_id` original.

### 3.5 `nethr engines status`

```
nethr engines status [--format text|json] [--check-clamav]
```

- Reporta `yara-x`, `clamav`, `hashlist` (quando configurado) e versões/estado.
- Sem `--check-clamav`, o ClamAV é reportado conforme configuração e probe
  rápido (PING em clamd ou existência do binário); nunca trava o comando.
- JSON: `kind: "engines_status"`, `engines[]` com `name`, `status`
  (`ready|degraded|unavailable|error`), `version`, `detail`,
  `ruleset_digest`, `rule_count`, `configuration` (sem segredos).
- Código de saída 0 mesmo com motores indisponíveis (é informação).

### 3.6 `nethr rules update` (Fase 2)

```
nethr rules update --from <DIR|URL> [--sha256 <HEX>] [--format json]
                   [--rules-dir <DIR>]
```

- `DIR`: lê `*.yar`/`*.yara` regulares diretamente do diretório (sem
  subdiretórios, sem symlinks), valida todos com YARA-X, calcula digest,
  instala em conjunto versionado e atualiza o ponteiro ativo.
- `URL`: somente `https://`; exige `--sha256`; limite de download e de
  extração; aceita um único arquivo `.yar`/`.yara` ou bundle `.zip` com
  caminhos relativos seguros. Sem checksum válido → `E_RULES_CHECKSUM`.
- Qualquer erro de compilação → `E_RULES_INVALID`, conjunto anterior intacto.
- `--rules-dir` instala em diretório alternativo (usado em testes).
- JSON: `kind: "rules_update"` com `digest`, `rule_count`, `source`,
  `installed_at`, `previous_digest`.

### 3.7 `nethr mcp` (Fase 3)

```
nethr mcp serve [--transport stdio] [--allow-root <DIR>]...
               [--allow-mutations]
```

- `stdio` é o transporte inicial. `--allow-root` pode repetir e é obrigatório
  para ferramentas que leem caminhos.
- `--allow-mutations` habilita ferramentas que alteram estado (ex.:
  `nethr_rules_update`); default desligado.
- Nenhum log vai para stdout (stdout é o protocolo).
- Contrato completo em [006](006-mcp-contract.md).

### 3.8 Comandos futuros (não implementar na v0.1)

`nethr rules status`, `nethr quarantine ...`, `nethr sandbox ...`,
`nethr config show`. Entram apenas quando houver spec/ADR e caso real.

## 4. Modelos JSON

Todo documento tem:

```json
{
  "schema_version": 1,
  "kind": "scan_result",
  "data": { }
}
```

`kind` ∈ `scan_result`, `analysis`, `analysis_list`, `hash_result`,
`engines_status`, `rules_update`, `report_content` (somente MCP, spec 006),
`error`, `version`.

- `scan_result.data`: `{ "analyses": [analysis | { "error": error }], "summary": { "count": 1, "verdict": "clean", "coverage_complete": true, "errors": 0 } }`.
- `analysis` é o objeto de análise (campos das specs 002/005: `analysis_id`,
  `created_at`, `tool`, `sample`, `verdict`, `findings`, `indicators`,
  `coverage`). Ele aparece dentro de `scan_result.data.analyses[]` e é o
  `data` do envelope `{ "schema_version": 1, "kind": "analysis", "data": ... }`
  devolvido por `report --format json`.
- `hash_result.data`: `{ "items": [ { "input_path": "...", "file_name": "...", "size_bytes": 123, "hashes": { "sha256": "..." } } ] }`.
- `engines_status.data`: `{ "engines": [ ... ] }`.
- `analysis_list.data`: `{ "analyses": [ ... ], "total": 10, "limit": 20, "offset": 0 }`.
- `error`:

```json
{
  "schema_version": 1,
  "kind": "error",
  "error": {
    "code": "E_NOT_FOUND",
    "message": "input path does not exist",
    "details": { "path": "missing.bin" }
  }
}
```

Códigos de erro (lista fechada; novos exigem atualização desta spec):

| Código | Significado | Exit |
|---|---|---|
| `E_USAGE` | argumentos inválidos, valor de enum inválido, combinação inválida | 2 |
| `E_CONFIG` | configuração inválida/ilegível | 1 |
| `E_NOT_FOUND` | caminho inexistente | 1 |
| `E_NOT_A_FILE` | caminho não é arquivo regular (ou diretório sem `--recursive`) | 1 |
| `E_IO` | erro de leitura/escrita | 1 |
| `E_POLICY_PATH` | caminho proibido (fora de root, symlink proibido, ADS) | 4 |
| `E_POLICY_MAX_FILE_BYTES` | arquivo excede `LIM-001` | 4 |
| `E_POLICY_MAX_FILES` | lote excede `LIM-003` | 4 |
| `E_POLICY_MUTATION_DISABLED` | ferramenta/ação mutante sem permissão (MCP) | 4 |
| `E_POLICY_OUTPUT_TOO_LARGE` | resposta excede `LIM-012` (MCP) | 4 |
| `E_STORAGE` | falha no SQLite | 1 |
| `E_RULES_INVALID` | regras não compilam | 1 |
| `E_RULES_CHECKSUM` | checksum ausente/divergente | 1 |
| `E_ENGINE_UNKNOWN` | nome de motor desconhecido em `--engines` | 2 |
| `E_INTERNAL` | erro não classificado (bug); inclui `request_id` | 1 |

Exit codes do processo:

| Código | Significado |
|---|---|
| 0 | comando concluiu e emitiu resultado |
| 1 | erro operacional (sem relatório de análise utilizável) |
| 2 | erro de uso (clap ou `E_USAGE`) |
| 3 | análise concluída e veredicto atingiu `--fail-on` |
| 4 | entrada recusada por política/limite |

Precedência: se a análise não puder ser produzida, vale 1/2/4; se produzida,
vale 3 quando `--fail-on` dispara, senão 0. Códigos de saída de motores
indisponíveis **não** alteram o exit code; o fato aparece em `coverage`.

`E_INTERNAL` nunca expõe backtrace em stdout; `--verbose` pode logar backtrace
em stderr.

## 5. Saída humana (`--format text`)

- Resumo por análise: nome, tamanho, SHA-256, formato, veredicto, cobertura
  (completa/incompleta), número de findings.
- Lista de findings: severidade, código, fonte, título (uma linha cada).
- Lista de limitações quando houver.
- No lote, resumo final agregado.
- Todo texto derivado da amostra passa por sanitização de caracteres de
  controle (inclui ESC/ANSI, CR, NUL) antes de ir para o terminal.
- Sem caixas largas dependentes de largura de terminal. Sem cor em pipe.

## 6. Saída Markdown/HTML (Fase 2 para HTML)

- Markdown: título, cabeçalho da amostra, veredicto + `statement`, cobertura,
  findings com evidência em bloco de código, indicadores, hashes. Escapa
  conteúdo da amostra para não quebrar a estrutura Markdown (blocos de código
  com fence dinâmica segura).
- HTML: documento autocontido, sem JavaScript, `Content-Security-Policy` com
  `default-src 'none'; style-src 'unsafe-inline'`, todo dado da amostra
  escapado, nenhuma URL da amostra vira link clicável. Detalhes em
  [005](005-storage-and-reports.md).

## 7. Compatibilidade

- Flags e códigos de saída são contrato. Renomear/remover flag ou mudar
  significado de código exige incremento de versão menor e nota no
  `CHANGELOG.md`; mudança incompatível de JSON incrementa `schema_version`.
- `--help` e `--version` são estáveis para automação: `--version` em JSON
  contém `name`, `version`, `schema_version`, `commit` (se disponível).
