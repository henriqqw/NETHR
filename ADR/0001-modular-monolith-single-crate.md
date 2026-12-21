# ADR-0001 — Monolito modular em um crate (lib + bin)

Status: proposto · Data: 2026-12-21

## Contexto

O NETHR precisa de módulos desacoplados e testáveis (análise, motores,
veredicto, persistência, relatórios, CLI, MCP), mas o requisito também exige
YAGNI/KISS e nenhum scaffold gigante. Um workspace com vários crates no dia
zero criaria fronteiras de compilação sem um consumidor real.

## Decisão

- Um único pacote Cargo `nethr`, edição 2024, com `src/lib.rs` (biblioteca) e
  `src/main.rs` (binário `nethr`).
- Módulos por responsabilidade: `cli`, `app` (casos de uso síncronos),
  `domain` (tipos puros), `analysis` (analisadores), `engines`, `verdict`,
  `storage`, `report`, `mcp`, `config`, `security`.
- A CLI e o MCP são adaptadores finos sobre os mesmos serviços de `app`; não
  existe lógica de análise dentro de `cli` ou `mcp`.
- Traits (portas) só são introduzidos onde existe mais de uma implementação
  real ou uma costura de teste comprovada. Motores de assinatura têm trait
  porque YARA-X, ClamAV e listas de hash compartilham o mesmo contrato.
- Async (Tokio) fica restrito ao servidor MCP. O pipeline de análise é
  síncrono; o MCP chama os casos de uso via `spawn_blocking`.
- Extração para workspace (`nethr-core`, `nethr-cli`, …) só acontece quando
  houver reuso externo, necessidade de compilação isolada ou fronteira de
  segurança que justifique — com novo ADR.

## Consequências

- Build e testes simples; um `Cargo.toml` para entender.
- Fronteiras viram disciplina de imports/revisão, não barreira do compilador.
- Testes de integração usam a biblioteca diretamente; testes de CLI executam o
  binário.
- Migrar para workspace depois é possível sem reescrever as capabilidades.

## Alternativas consideradas

- **Workspace multi-crate imediato:** overhead de manifests, features e
  versionamento sem benefício concreto; adiado.
- **Só `main.rs`:** dificulta testes unitários e reuso pelo MCP; rejeitado.
- **Hexagonal completo com traits para tudo:** abstrações sem segundo caso de
  uso; viola YAGNI; rejeitado.

## Referências

- `specs/001-product-scope.md` §6
- `ARCHITECTURE.md`
