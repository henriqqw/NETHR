# ADR-0006 — SQLite via rusqlite bundled e snapshot do relatório

Status: proposto · Data: 2026-12-21

## Contexto

O NETHR precisa de histórico consultável, persistência local sem serviço e
build simples em Windows/Linux. O histórico inclui o relatório completo, que
evolui com o schema; consultas necessárias na v0.1 são listagem recente,
filtro por veredicto e (futuro) busca por hash/caminho.

## Decisão

- SQLite embutido via `rusqlite` **0.44.0** com feature `bundled`; sem
  dependência de biblioteca SQLite do sistema.
- Acesso síncrono; uma conexão de escrita por processo; WAL, `foreign_keys`,
  `busy_timeout = 5000`.
- Migrações com `PRAGMA user_version`; banco mais novo que o binário falha
  com `E_STORAGE`, nunca é rebaixado.
- **Uma fonte de verdade por análise:** o relatório canônico serializado em
  `analyses.report_json`. Colunas de índice (id, data, sha256, veredicto,
  cobertura, caminho) são derivadas do snapshot e verificadas em teste. Não há
  tabelas normalizadas de findings/checks.
- Escrita de uma análise em transação única; `--no-store` pula persistência.
- `nethr report <id>` lê o snapshot e renderiza; não reanalisa.
- Retenção: sem expurgo automático na v0.1.

## Consequências

- Um arquivo local, backup trivial, sem servidor.
- Requer compilador C para o SQLite no build (MSVC Build Tools no Windows);
  já era necessário para `rusqlite`, não muda a decisão de toolchain.
- O snapshot cresce com limites de findings/evidência; o expurgo futuro
  precisa de spec.
- Consultas analíticas complexas sobre findings usam `json_extract`; se o
  histórico crescer, normalizar depois é uma migração, não uma mudança de
  contrato externo.

## Alternativas consideradas

- **`sqlx` assíncrono:** runtime async no núcleo síncrono e complexidade de
  macro/compilador; rejeitado.
- **Diesel:** ORM e dependências pesadas para 2–3 tabelas; rejeitado.
- **Arquivos JSON por análise:** simples, mas sem índice/consulta e com
  corrupção parcial; rejeitado.
- **Só tabelas normalizadas:** exige reconstruir o relatório e migrar várias
  tabelas a cada campo novo; o snapshot é mais estável.

## Referências

- https://sqlite.org/
- https://crates.io/crates/rusqlite/0.44.0
- `specs/005-storage-and-reports.md`
