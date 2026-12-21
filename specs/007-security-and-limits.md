# 007 — Segurança, limites, configuração e modelo de ameaças

Status: rascunho para aprovação · Versão do documento: 0.1 · Data: 2026-12-21

## 1. Modelo de ameaças

| Ativo | Ameaça | Controle |
|---|---|---|
| Host do analista | Execução acidental de amostra | O NETHR nunca executa a amostra; sem shell, sem `Command` com dados da amostra; ClamAV recebe a amostra por stdin/stream, não por caminho em argumento |
| Host do analista | Exploração de parser (PE/ELF/ZIP/PDF) | Parsers Rust seguros (sem `unsafe` no crate), limites de bytes/entradas, entradas malformadas tratadas como erro, testes com truncamento/fuzz futuro |
| Host do analista | Consumo excessivo de memória/CPU/disco | `LIM-xxx` ativos por padrão, streaming para hash/ClamAV, leitura limitada para analisadores, timeout por motor, máximo de arquivos |
| Host do analista | Archive bomb / path traversal | ZIP nunca extraído para disco na v0.1; guardas de tamanho/ratio/entradas; nomes relativos sem `..`, absolutos ou symlinks quando houver extração |
| Host do analista | Injeção de terminal | Sanitização de caracteres de controle (C0/C1/ESC/ANSI/NUL) em toda saída textual; JSON escapa por `serde_json` |
| Analista/agente | Injeção de HTML/Markdown | Escaping completo em HTML/Markdown, CSP sem scripts, nenhuma URL da amostra vira link ativo |
| Agente de IA | Prompt injection via amostra/metadados | Conteúdo da amostra é dado; ferramentas não executam instruções; metadados de não confiança; `AGENTS.md` |
| Host do analista | Escrita fora do destino | Escrita apenas em `<home>` (SQLite/regras) e em `--output`; atômica; sem sobrescrita sem `--force`; MCP sem `--output` |
| Dados locais | Exposição acidental | Nada sai da máquina; única rede é `rules update` HTTPS explícito; sem telemetria; sem upload de amostra |
| Cadeia de suprimentos | Dependência maliciosa/vulnerável | `Cargo.lock` commitado, `cargo deny`/`cargo audit` no CI, mínimo de dependências, avaliação de build scripts (LIEF adiado por baixar artefatos), revisão antes de atualizar |
| Segredos | Vazamento em logs/config | Nenhum segredo exigido na v0.1; logs não incluem bytes da amostra; token HTTP (futuro) lido de ambiente/arquivo, nunca impresso |

Fora do modelo: comprometimento do kernel/host, amostra executada por outro
programa, adulteração do binário do NETHR, amostra explorando CPU/hardware
após ser apenas lida (mitigado por Rust seguro e parsers consolidados), e
segurança do endpoint remoto do ClamAV (operador).

## 2. Limites (`LIM-xxx`)

Defaults; sobrescrevíveis por configuração/CLI, salvo indicação. Valores
inválidos (zero/negativo/fora de faixa) → `E_CONFIG`/`E_USAGE`.

| ID | Limite | Default | Escopo |
|---|---|---|---|
| LIM-001 | `max_file_bytes` (recusa dura) | 1.073.741.824 (1 GiB) | arquivo individual; hash e varredura |
| LIM-002 | `max_analysis_bytes` (bytes lidos por analisadores de conteúdo) | 67.108.864 (64 MiB) | PE/ELF/strings/scripts/documentos |
| LIM-003 | `max_files_per_scan` | 10.000 | lote/recursão; exceder recusa antes de analisar |
| LIM-004 | `max_findings_per_analysis` | 500 | findings persistidos/reportados; exceder trunca e marca `FINDINGS_TRUNCATED` |
| LIM-005 | `strings.max_count` / `strings.min_length` / `strings.max_bytes_each` | 5.000 / 4 / 4.096 | extração de strings |
| LIM-006 | `max_evidence_bytes` | 2.048 | cada valor de evidência/indicador; exceder trunca com `truncated: true` |
| LIM-007 | `max_indicators` | 2.000 | indicadores por análise |
| LIM-008 | `engine_timeout_seconds` | 300 | por motor por arquivo; ClamAV default 120 (config própria); timeout → `ENGINE_TIMEOUT` |
| LIM-009 | Archive | entradas 1.000; entrada 64 MiB; total descomprimido 256 MiB; ratio 100:1 | ZIP/arquivos; sem extração para disco na v0.1 |
| LIM-010 | Ruleset | 32 MiB; 20.000 regras; 512 arquivos | carga e `rules update` |
| LIM-011 | `max_walk_depth` | 32 | recursão de diretórios |
| LIM-012 | `mcp.max_report_bytes` | 1.048.576 | resposta textual de `nethr_report` no MCP |

Regras de aplicação:

- LIM-001 e LIM-003 recusam a entrada (`E_POLICY_MAX_FILE_BYTES`,
  `E_POLICY_MAX_FILES`, exit 4). Nos lotes, arquivo individual acima de
  LIM-001 vira erro embutido no item e os demais continuam; diretório acima de
  LIM-003 é recusado por inteiro.
- LIM-002 e LIM-005..LIM-007 não recusam a amostra: reduzem o escopo e
  registram limitação + `coverage.complete = false` quando aplicável.
- LIM-004 trunca findings e registra `FINDINGS_TRUNCATED`.
- LIM-008 expira o motor e registra `ENGINE_TIMEOUT`; a análise continua.
- LIM-009 protege o analisador ZIP: se declarar entradas/bytes/ratio acima do
  limite, o arquivo é analisado apenas nos campos de cabeçalho seguros e a
  limitação `ARCHIVE_LIMIT` é registrada; nenhuma entrada é descomprimida
  além do limite.
- Limites de arquivo e de lote são checados antes de abrir/ler o conteúdo
  quando os metadados permitem; durante a leitura, o limite é reforçado
  (arquivo pode crescer entre `stat` e leitura).

## 3. Caminhos e arquivos

- Apenas arquivos regulares são analisados. Pipes, sockets, dispositivos e
  diretórios (sem `--recursive`) → `E_NOT_A_FILE`.
- No CLI, um symlink explícito para arquivo regular é resolvido e analisado
  (intenção do operador); na varredura recursiva, symlinks são ignorados.
  No MCP, o alvo canônico precisa permanecer dentro do root.
- Device paths do Windows (`\\.\`, `\\?\GLOBALROOT`) e ADS (`foo:bar`) são
  recusados (`E_POLICY_PATH`). Caminhos UNC são aceitos no CLI se o arquivo
  for regular e legível; no MCP, somente se um root configurado cobrir o
  compartilhamento.
- A amostra é aberta somente leitura; nunca `mmap` com escrita; nunca `chmod`,
  `rename`, `delete` ou `copy` da amostra na v0.1.
- Nomes de arquivo são exibidos sanitizados no texto; no JSON são strings
  escapadas (incluindo `\u0000`–`\u001f`).

## 4. Conteúdo hostil e prompt injection

- Toda string vinda da amostra, de regras YARA (meta/descrição) ou de
  resposta de motor é dado. O código nunca faz `eval`, invocação de shell,
  interpretação de URL ou navegação a partir desse conteúdo.
- Saída de terminal sanitiza caracteres de controle; `title`/`description`
  nunca são montados com conteúdo da amostra sem sanitização.
- HTML: ver spec 005 §4.3.
- MCP: ver spec 006 §5.
- O relatório Metadados nunca inclui a amostra bruta; strings aparecem apenas
  como evidência/indicador limitado, com offsets.

## 5. Rede

- Operação normal (scan, hash, history, report, engines status, MCP): zero
  rede. Nenhum DNS, socket ou HTTP é aberto.
- `rules update --from https://...` (Fase 2): única operação de rede, explícita,
  com HTTPS obrigatório, checksum SHA-256 obrigatório, limite de download e
  timeout. Sem redirecionamentos para esquemas diferentes de HTTPS; redireção
  para host diferente exige `--allow-redirect-host` (ou é recusada; fixar na
  implementação e testar). Não envia dados da amostra nem histórico.
- ClamAV `clamd` pode apontar para host remoto por configuração explícita do
  operador; a amostra é então enviada ao endpoint configurado. Documentar no
  `engines status` e no README que isso configura transferência de amostra.
  Default: endpoint local (`tcp://127.0.0.1:3310`).
- Nenhuma telemetria, update check, feed automático ou API de reputação.

## 6. Configuração e diretórios

Home efetivo, em ordem: `--home` > `NETHR_HOME` > diretório local de dados da
plataforma (`directories`: `data_local_dir()/nethr` no Windows; equivalente
XDG no Linux). Config, em ordem: `--config` > `NETHR_CONFIG` >
`<home>/config.toml` > defaults. Precedência por chave: CLI > ambiente >
arquivo > default.

Arquivo TOML (chaves iniciais; comentários em inglês no template gerado):

```toml
[limits]
max_file_bytes = 1073741824
max_analysis_bytes = 67108864
max_files_per_scan = 10000
max_findings_per_analysis = 500
max_evidence_bytes = 2048
max_indicators = 2000
max_walk_depth = 32
engine_timeout_seconds = 300

[strings]
min_length = 4
max_count = 5000
max_bytes_each = 4096

[archive]
max_entries = 1000
max_entry_bytes = 67108864
max_total_bytes = 268435456
max_ratio = 100

[rules]
max_total_bytes = 33554432
max_rule_count = 20000
max_files = 512

[engines.yara]
enabled = true
rules_dirs = []            # vazio = conjunto ativo em <home>/rules

[engines.clamav]
enabled = true
mode = "auto"              # auto | clamd | clamscan
clamd_endpoint = "tcp://127.0.0.1:3310"
clamscan_path = "clamscan"
timeout_seconds = 120

[engines.hashlist]
enabled = false
paths = []

[mcp]
max_report_bytes = 1048576
```

- Chave desconhecida no arquivo de configuração é erro (`E_CONFIG`) na v0.1
  (falha cedo contra typo); comentários e chaves conhecidas são aceitos.
- Variáveis de ambiente de configuração: `NETHR_HOME`, `NETHR_CONFIG`,
  `NETHR_LOG` (filtro de log), `NETHR_NO_COLOR`. Sem variáveis para cada
  chave na v0.1 (flag/arquivo bastam).
- O arquivo de configuração nunca contém bytes de amostra; o template
  documentado é a referência. `--help` não imprime valores sensíveis.

## 7. Logging e erros

- `tracing` para stderr; nível via `RUST_LOG`/`NETHR_LOG`/`--verbose`.
- Logs incluem código do erro, caminho, tamanho, duração e nome do motor;
  nunca bytes da amostra, conteúdo de strings ou a chave de API futura.
- Erros esperados viram códigos estáveis (spec 003 §4); `E_INTERNAL` só para
  bug e loga backtrace apenas com `--verbose`.
- Nenhum `unwrap`/`expect` em entrada de usuário/arquivo; `forbid(unsafe_code)`.

## 8. SQLite e integridade

- Queries sempre parametrizadas; nunca interpolar caminho, nome ou conteúdo
  em SQL.
- WAL e transações; banco local com permissões do usuário. O NETHR não cria
  banco em compartilhamento de rede por padrão (caminho `<home>`).
- Backups não são automáticos na v0.1; o banco é recriável a partir das
  amostras. Documentar que `--no-store` evita qualquer persistência.

## 9. Quarentena e sandbox dinâmica (Fase 5, não v0.1)

Não implementar agora. Requisitos mínimos quando entrarem:

- **Sandbox:** opt-in explícito por execução; backend externo isolado (VM/API
  de sandbox dedicado), nunca o host; rede desligada por padrão; snapshot
  limpo obrigatório; timeout e kill do ambiente; relatório separa achados
  dinâmicos dos estáticos; threat model e ADR próprios; sem execução no
  Windows do analista sem isolamento.
- **Quarentena:** comando explícito, cópia (não mover por padrão) para
  diretório com permissões restritas do usuário, nome endereçável por SHA-256,
  metadados de origem, sem execução do arquivo quarentenado, operação de
  restauração explícita, registro no histórico. Nada disso é stub na v0.1.

## 10. Dependências e cadeia de suprimentos

- `Cargo.lock` commitado; builds com `--locked`. Versões mínimas e MSRV em
  `TECH_STACK.md`.
- CI executa `cargo deny check` (licenças/avisos/duplicatas) e `cargo audit`
  quando disponíveis; falha de aviso crítico bloqueia release, não o
  desenvolvimento local.
- Build scripts de crates são revisados antes da adoção; LIEF foi adiado
  justamente porque `lief-build` baixa artefatos nativos durante o build
  (ADR-0005). YARA-X é Rust puro e traz `wasmtime` transitivo; a versão fica
  fixada no `Cargo.lock` e avisos são monitorados (ADR-0003).
- ClamAV é externo (GPL-2.0); o projeto não linka bibliotecas GPL. O
  executável/servidor do ClamAV é fornecido pelo operador.

## 11. Relato de vulnerabilidades

Quando o repositório for publicado, usar o canal privado de security advisory
do repositório (não abrir issue pública com detalhes exploráveis). Até lá,
registrar o contato em `SECURITY.md` no início da Fase 1.

## 12. Critérios de segurança da Fase 1

- Testes cobrem: path traversal, symlink recursivo, arquivo especial, arquivo
  acima de LIM-001, lote acima de LIM-003, análise truncada, nome/string com
  ANSI/ESC/CR/NUL, HTML/Markdown injection, SQL injection em filtros de
  histórico, JSON inválido de motor, timeout de motor.
- Nenhuma chamada a `Command` no crate na Fase 1 (ClamAV só na Fase 2, com
  argumentos fixos e amostra por stdin).
- `grep` de revisão confirma ausência de `unsafe`, `unwrap` em código de
  produção e segredos no repositório.
