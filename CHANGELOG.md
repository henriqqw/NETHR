# Changelog

Formato baseado em [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/).
O projeto não tem release ainda; a versão segue SemVer quando publicada.

## [Unreleased]

### Added

- Fase 0 (especificação): auditoria de ambiente e pesquisa de referências em
  `docs/RESEARCH.md`.
- Especificações normativas em `specs/`: escopo/requisitos, pipeline e
  veredicto, contrato CLI/JSON/exit codes, motores e regras, persistência e
  relatórios, MCP e segurança/limites.
- ADRs 0001–0011 (monolito modular, estático primeiro, YARA-X, ClamAV
  externo, parsers Rust/LIEF adiado, SQLite, JSON-first, veredicto,
  MCP/rmcp, arquivos compactados, configuração/paths).
- Documentação de projeto: `README.md`, `ARCHITECTURE.md`, `TECH_STACK.md`,
  `ROADMAP.md`, `TESTING.md`, `SECURITY.md`, `CONTRIBUTING.md`, `AGENTS.md`.

### Notas

- Nenhum código de produção, binário, teste ou release foi criado. Versões de
  crates foram resolvidas do crates.io em 2026-12-21, mas a compilação ainda
  não foi executada (Gate G0).
- Licença do projeto ainda a definir (recomendação: `MIT OR Apache-2.0`).
