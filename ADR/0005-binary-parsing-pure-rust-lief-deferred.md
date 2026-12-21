# ADR-0005 — Parsing binário em Rust puro; LIEF adiado

Status: proposto · Data: 2026-12-21

## Contexto

A stack de referência cita LIEF para parsing de binários. O LIEF tem bindings
oficiais Rust agora (`lief` 1.0.0, Apache-2.0, MSRV 1.85), mas depende de
`lief-ffi` → `lief-build`, que usa `reqwest` para **baixar artefatos nativos
LIEF durante o build**. Isso afeta builds offline, reprodutibilidade e
cadeia de suprimentos, além de exigir biblioteca C++ compilada.

A v0.1 precisa de PE e ELF básicos: cabeçalhos, seções/segmentos, entropia,
imports/exports, bibliotecas dinâmicas.

## Decisão

- v0.1 usa o crate puro Rust **goblin 0.10.7** (MIT) para PE, ELF e Mach-O.
  Nenhum build script próprio baixa artefatos.
- LIEF é **adiado** para a Fase 4. Um spike avaliará:
  - build offline (vendoring/checksum dos artefatos), tempo de build, tamanho;
  - campos realmente necessários que o goblin não oferece (ex.: recursos PE,
    .NET metadata, Authenticode detalhado, DEX);
  - licença e manutenção.
- Se adotado, LIEF entra como feature opcional, com versão fixada e origem de
  artefatos verificada, via ADR que supersede ou emenda este; nunca substitui
  o parser padrão sem teste de regressão.
- `object` (0.41.1) fica como alternativa complementar para leitura unificada
  se surgir um caso concreto; não é dependência inicial (evitar dois parsers
  para a mesma coisa).

## Consequências

- Build reproduzível e offline depois de `cargo fetch`; sem download em
  build script.
- Cobertura de metadados menor que a do LIEF na v0.1; documentada nos
  relatórios (o analisador PE informa o que extraiu).
- Um risco de robustez de parser permanece; mitigado por Rust seguro, limites
  e testes com entradas truncadas/malformadas.

## Alternativas consideradas

- **LIEF agora:** mais metadados, mas build com download em tempo de
  compilação e superfície nativa C++; rejeitado para a v0.1.
- **`pelite`:** ótimo para PE, mas não cobre ELF; adicionar dois parsers
  específicos é mais manutenção.
- **Escrever parser próprio:** reinventa formato complexo e aumenta risco;
  rejeitado.

## Referências

- https://github.com/lief-project/LIEF
- https://crates.io/crates/lief/1.0.0
- https://crates.io/crates/lief-build/1.0.0
- https://crates.io/crates/goblin/0.10.7
- `TECH_STACK.md`, `specs/002-analysis-pipeline.md` §5.3
