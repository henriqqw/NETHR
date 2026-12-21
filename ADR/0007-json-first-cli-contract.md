# ADR-0007 — Contrato JSON-first, erros estruturados e exit codes

Status: proposto · Data: 2026-12-21

## Contexto

O consumidor principal inclui agentes de IA e scripts. Texto humano é
ambíguo e frágil de parsear; erros precisam ser classificado sem capturar
stderr; o mesmo contrato deve servir CLI, persistência e MCP.

## Decisão

- Tipos Rust (`serde`) são a fonte de verdade dos modelos; JSON é o contrato
  de máquina. Markdown/HTML/texto são renderizações do mesmo modelo.
- Envelope uniforme `{ "schema_version": 1, "kind": "...", "data": ... }`;
  erros usam `{ "schema_version": 1, "kind": "error", "error": { code,
  message, details } }`.
- Em `--format json`, stdout contém exatamente um documento (resultado ou
  erro); logs e diagnóstico vão para stderr. O processo usa exit codes
  estáveis: 0 resultado, 1 erro operacional, 2 uso inválido, 3 `--fail-on`
  atingido, 4 política/limite.
- Códigos de erro são uma lista fechada na spec 003; novos códigos exigem
  atualização da spec e teste.
- `schemars` gera JSON Schema para as entradas/saídas das ferramentas MCP e
  para validação de contrato; snapshots de schema são verificados em teste.
- Mudança incompatível incrementa `schema_version`; campos opcionais novos
  não incrementam.
- `--fail-on` dá controle explícito de exit code por veredicto; o default
  `never` mantém 0 para análise concluída.

## Consequências

- Agentes não precisam parsear humano; testes de contrato são diretos.
- Todo comando novo precisa definir modelo, erros e exit codes antes de
  codar (SDD).
- Renderizações humanas podem evoluir sem quebrar automação, desde que o JSON
  permaneça compatível.

## Alternativas consideradas

- **JSON ad hoc por comando:** inconsistência e retrabalho com MCP; rejeitado.
- **Só texto com `--json` opcional:** o JSON vira cidadão de segunda classe;
  rejeitado.
- **Exit code = veredicto sempre (estilo LMD):** força o chamador que quer o
  relatório a tratar "malicioso" como erro; `--fail-on` explícito é melhor.

## Referências

- `specs/003-cli-contract.md`
- LMD JSON v1.2 e exit codes (`docs/RESEARCH.md`)
- ThreatFlux file-scanner (JSON + MCP)
