# Architecture Decision Records

Registro das decisões arquiteturais do NETHR. Cada ADR é imutável depois de
aceito; mudança de decisão cria um ADR novo que supersede o anterior.

Status possíveis: `proposto`, `aceito`, `supersedido por ADR-xxxx`,
`rejeitado`.

| ADR | Decisão | Status |
|---|---|---|
| [0001](0001-modular-monolith-single-crate.md) | Monolito modular em um crate (lib + bin) | proposto |
| [0002](0002-static-first-no-execution.md) | Análise estática primeiro; nunca executar a amostra | proposto |
| [0003](0003-yara-x-engine.md) | YARA-X como motor de assinaturas embutido | proposto |
| [0004](0004-clamav-external-engine.md) | ClamAV como motor externo via clamd/clamscan | proposto |
| [0005](0005-binary-parsing-pure-rust-lief-deferred.md) | Parsing binário em Rust puro; LIEF adiado | proposto |
| [0006](0006-sqlite-rusqlite.md) | SQLite via rusqlite bundled e snapshot do relatório | proposto |
| [0007](0007-json-first-cli-contract.md) | Contrato JSON-first, erros estruturados e exit codes | proposto |
| [0008](0008-verdict-model.md) | Veredicto determinístico com cobertura, sem score numérico | proposto |
| [0009](0009-mcp-rmcp-stdio-first.md) | MCP via rmcp, stdio primeiro, roots obrigatórios | proposto |
| [0010](0010-archive-handling.md) | Arquivos compactados sem extração e com limites | proposto |
| [0011](0011-config-and-paths.md) | Home, configuração TOML e escrita atômica | proposto |

## Template

```
# ADR-xxxx — Título

Status: proposto | aceito | supersedido por ADR-yyyy | rejeitado
Data: YYYY-MM-DD

## Contexto
## Decisão
## Consequências
## Alternativas consideradas
## Referências
```
