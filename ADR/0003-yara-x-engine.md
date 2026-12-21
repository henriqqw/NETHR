# ADR-0003 — YARA-X como motor de assinaturas embutido

Status: proposto · Data: 2026-12-21

## Contexto

YARA é o padrão de fato para regras de malware. O YARA-X é a reimplementação
oficial do VirusTotal em Rust, com crate `yara-x` mantido e documentado,
usado em produção. A alternativa seria linkar a biblioteca C do YARA ou
invocar um binário `yr`/`yara`.

## Decisão

- Usar o crate oficial `yara-x` **1.25.0** (BSD-3-Clause, MSRV 1.95) em
  processo, com features default.
- A versão fica fixada em `Cargo.lock` e declarada em `TECH_STACK.md`. O MSRV
  do projeto é 1.95 por causa dessa dependência.
- Regras são compiladas em processo; erros são reportados por arquivo;
  varredura usa `Scanner::set_timeout` para respeitar `LIM-008`.
- Resultados são consumidos pela API Rust (match, regra, strings casadas,
  offset), não por parsing de saída de CLI.
- O `yara-x` é Rust puro e não exige `protoc` (a feature `protoc` é separada
  da geração de código em Rust puro; o binário `protoc` não está instalado
  neste ambiente).
- Transparência de supply chain: `yara-x` 1.25.0 depende de `wasmtime` 48.x
  de forma não opcional em alvos não-WASM. O lockfile fixa a versão; CI roda
  `cargo audit`/`cargo deny` e a equipe monitora avisos. Um patch/vendor só é
  aplicado se houver aviso que afete o uso, seguindo o precedente do
  ThreatFlux file-scanner, e exige registro neste ADR.
- Nenhum conjunto próprio de regras é distribuído na v0.1; o usuário fornece
  regras locais (ou instala via `rules update`).

## Consequências

- Motor rápido, memória segura, API estruturada e sem dependência de binário
  externo.
- Custo de compilação e tamanho do binário maiores por causa do wasmtime.
- Dependência de uma versão recente de Rust (1.95+).
- Regras com recursos específicos de YARA clássico podem diferir; a
  compatibilidade é a documentada pelo YARA-X.

## Alternativas consideradas

- **YARA C via bindings:** exigiria C toolchain e `unsafe`, além de
  manutenção dos bindings; rejeitado para a v0.1.
- **Invocar `yr`/`yara` como subprocesso:** exigiria instalar binário externo,
  parsing de texto e menos dados estruturados; rejeitado.
- **Só usar o YARA interno do ClamAV:** subconjunto limitado de sintaxe,
  perde recursos e não funciona sem ClamAV; rejeitado.
- **YARA-X com features reduzidas:** avaliado; o ganho de tamanho não
  compensa o risco de remover módulos necessários (PE/ELF/hash) e
  `wasmtime` permanece não opcional. Default mantido.

## Referências

- https://github.com/VirusTotal/yara-x
- https://crates.io/crates/yara-x/1.25.0
- `specs/004-engines-and-rules.md` §3
- `docs/RESEARCH.md` (nota de supply chain do ThreatFlux)
