# NETHR — Stack tecnológica

> Versões resolvidas do crates.io e metadados inspecionados em
> **2026-12-21** (ver `docs/RESEARCH.md`). Nenhum build de dependência foi
> executado ainda; a validação de compilação é o **Gate G0** da Fase 1
> (`ROADMAP.md`). Ao criar o `Cargo.toml`, as versões entram como abaixo e o
> `Cargo.lock` é commitado; divergência exige atualização deste arquivo.

## 1. Linguagem e toolchain

| Item | Valor | Observação |
|---|---|---|
| Linguagem | Rust, edição 2024 | alvo único; `#![forbid(unsafe_code)]` na raiz do crate |
| Toolchain local | rustc/cargo 1.98.0 (x86_64-pc-windows-msvc), rustup em `C:\Users\caosdev\.cargo\bin` | diretório não está no PATH padrão de shells novos; scripts/CI devem resolver o binário |
| MSRV | **1.95** | imposto por `yara-x` 1.25.0 (`rust-version = 1.95.0`) |
| Alvos | Windows 11 x86_64 (primário); Linux x86_64 (CI/portabilidade) | macOS não é alvo testado na v0.1; goblin/Rust são portáveis, CI decide |
| Compilador C | MSVC Build Tools (VS 2022/2026 presentes; `cl.exe` 14.44 localizado) | necessário para `rusqlite` bundled (SQLite C) |
| CMake | instalado (não exigido pela v0.1) | LIEF adiado; ver ADR-0005 |
| `protoc` / `clang` / Python | ausentes no ambiente | não exigidos pela stack escolhida; YARA-X gera código em Rust puro |
| Docker / WSL2 | instalados; Ubuntu e docker-desktop disponíveis | opcional para teste de integração real do ClamAV (Fase 2) |
| ClamAV / YARA clássico | não instalados | ClamAV é externo opcional; motor YARA é o crate YARA-X |

## 2. Dependências de produção

Legenda de fase: `1` = Fase 1 (v0.1), `2` = Fase 2, `3` = Fase 3 (MCP),
`4` = Fase 4.

| Crate | Versão | Licença | Fase | Papel e justificativa |
|---|---|---|---|---|
| `clap` | 4.6.10 | MIT/Apache-2.0 | 1 | CLI declarativa (derive, `env`, help). Padrão do ecossistema; gera exit 2 consistente |
| `serde` | 1.0.230 | MIT/Apache-2.0 | 1 | Modelos serializáveis; fonte única dos contratos JSON |
| `serde_json` | 1.0.157 | MIT/Apache-2.0 | 1 | Saída JSON e parsing de respostas de motor |
| `rusqlite` | 0.44.0 (`bundled`) | MIT | 1 | SQLite embutido sem dependência do sistema (ADR-0006) |
| `yara-x` | 1.25.0 (features default) | BSD-3-Clause | 1 | Motor de assinaturas em processo (ADR-0003). Traz `wasmtime` 48.x transitivo |
| `goblin` | 0.10.7 | MIT | 1 | Parsing PE/ELF/Mach-O em Rust puro (ADR-0005) |
| `infer` | 0.22.0 | MIT | 1 | Estimativa de MIME para formatos não interpretados; detecção dos formatos analisados é própria |
| `sha2` | 0.11.3 | MIT/Apache-2.0 | 1 | SHA-256 em streaming |
| `sha1` | 0.11.0 | MIT/Apache-2.0 | 1 | SHA-1 em streaming (compatibilidade) |
| `md-5` | 0.11.0 | MIT/Apache-2.0 | 1 | MD5 em streaming (compatibilidade) |
| `hex` | 0.4.3 | MIT/Apache-2.0 | 1 | Codificação hexadecimal de digests |
| `regex` | 1.13.2 | MIT/Apache-2.0 | 1 | Extração de indicadores e heurísticas de script (Fase 2); padrões fixos no código |
| `thiserror` | 2.0.21 | MIT/Apache-2.0 | 1 | Erros tipados no núcleo; sem `anyhow` em biblioteca |
| `tracing` | 0.1.45 | MIT | 1 | Log estruturado em stderr |
| `tracing-subscriber` | 0.3.24 | MIT | 1 | Formatação/filtro de log |
| `chrono` | 0.4.46 | MIT/Apache-2.0 | 1 | Timestamps RFC 3339 UTC; já transitivo via rmcp |
| `uuid` | 1.29.3 (features `v7`, `serde`) | Apache-2.0/MIT | 1 | `analysis_id` ordenável por tempo |
| `toml` | 1.2.3 | MIT/Apache-2.0 | 1 | Configuração TOML (ADR-0011) |
| `directories` | 6.0.0 | MIT/Apache-2.0 | 1 | Diretório local de dados por plataforma |
| `schemars` | 1.2.3 | MIT | 1/3 | JSON Schema derivado dos tipos; usado pelo MCP e exportado em `schemas/` |
| `zip` | 9.10.0 (features mínimas de leitura/deflate) | MIT | 2 | Inspeção de ZIP sem extração (ADR-0010) |
| `ureq` | 3.6.0 | MIT/Apache-2.0 | 2 | HTTPS bloqueante para `rules update --from URL`; sem tokio no núcleo |
| `rmcp` | 3.16.0 (features `server`, `transport-io`, macros/default) | Apache-2.0 | 3 | SDK oficial Rust do MCP (ADR-0009) |
| `tokio` | 1.55.0 (features `rt-multi-thread`, `macros`, `io-std`, `signal`) | MIT | 3 | Runtime apenas do servidor MCP |

Notas:

- `yara-x` 1.25.0 exige Rust 1.95. O build usa geração de código em Rust puro
  (`generate-proto-code` → `protobuf-codegen`/`protobuf-parse`); não requer o
  binário `protoc`. A dependência transitiva `wasmtime` 48.0.10 (não opcional
  em alvos não-WASM) é o principal item de monitoramento de segurança e
  tamanho do build; ver ADR-0003.
- `chrono` é usado em vez de `time` para não duplicar bibliotecas de data,
  já que `rmcp` traz `chrono` por default.
- `tokio` não entra no pipeline; o núcleo permanece síncrono.
- `regex` é usada com padrões estáticos e entrada limitada; nunca com regex
  fornecida pelo usuário na v0.1.
- `clap_complete`, `comfy-table`, `indicatif`, `tera`/`minijinja`, `reqwest`
  não são adotados: completions/UI ficam para quando houver demanda; os
  renderizadores são funções Rust testáveis.

## 3. Dependências de desenvolvimento

| Crate | Versão | Papel |
|---|---|---|
| `tempfile` | 3.27.0 | diretórios isolados de teste (`NETHR_HOME`, DB, output) |
| `assert_cmd` | 2.2.2 | executar o binário `nethr` em testes de integração |
| `predicates` | 3.1.4 | asserções sobre stdout/stderr/exit code |

Ferramentas externas de verificação (não são dependências do crate):
`cargo fmt`, `cargo clippy`, `cargo audit`, `cargo deny`, `cargo llvm-cov`
(opcional). Nenhuma está presumida instalada no ambiente atual.

## 4. Avaliados e não adotados (agora)

| Tecnologia | Versão avaliada | Motivo |
|---|---|---|
| `lief` (bindings oficiais Rust) | 1.0.0 (Apache-2.0, MSRV 1.85) | `lief-ffi`/`lief-build` baixam artefatos nativos via rede em tempo de build; C++ nativo pesado; desnecessário para v0.1. Spike na Fase 4 (ADR-0005) |
| `object` | 0.41.1 | parser unificado; sobrepõe-se ao goblin sem caso concreto; reavaliar se necessário |
| `pelite` | 0.10.0 | só PE; não cobre ELF |
| `clamav-client` | 2.3.0 | protocolo pequeno; implementação própria dá controle de timeouts/limites sem dependência (ADR-0004) |
| ClamAV linkado (`libclamav`) | GPL-2.0 | contaminação de licença e build nativo; integração é externa (ADR-0004) |
| `sqlx` / `diesel` | — | complexidade async/ORM sem necessidade para o schema v1 (ADR-0006) |
| `anyhow` | 1.0.105 | erros tipados no núcleo; dispensável na v0.1 |
| ML/ONNX, YARA clássico, Python/Node bridge | — | fora de escopo; YARA-X cobre assinaturas (ADR-0003) |

## 5. Licenças

- Todas as dependências de produção listadas são permissivas (MIT, Apache-2.0,
  BSD-3-Clause) e compatíveis com uma licença permissiva do projeto.
- ClamAV (GPL-2.0) permanece um processo externo; o projeto não distribui nem
  linka código GPL.
- A licença do projeto ainda está em aberto (recomendação: `MIT OR
  Apache-2.0`). Definida antes da Fase 1, com arquivo `LICENSE` correspondente.

## 6. Requisitos de build

1. Rust 1.95+ (local: 1.98.0 via `C:\Users\caosdev\.cargo\bin`).
2. MSVC Build Tools com `cl.exe` e Windows SDK (para SQLite C via `rusqlite`).
3. Acesso ao crates.io no primeiro build (ou vendor cache); builds
   subsequentes com `--locked` são offline após `cargo fetch`.
4. Nenhum download em tempo de build além do próprio Cargo (sem `lief-build`,
   sem `protoc`).
5. Docker (opcional): teste de integração real com ClamAV na Fase 2.

## 7. Estratégia de reprodução e atualização

- `Cargo.lock` commitado; CI e releases usam `cargo build --locked`.
- `cargo deny check` cobre licenças, avisos e duplicatas; `cargo audit` cobre
  RUSTSEC. Falha crítica bloqueia release.
- Atualização de dependência exige: changelog lido, `cargo test` + clippy +
  fmt, nota no `CHANGELOG.md`; mudança de arquitetura/licença/segurança exige
  ADR.
- Versões deste arquivo são atualizadas junto com o `Cargo.toml`.

## 8. O que foi realmente validado até agora

| Verificação | Resultado |
|---|---|
| Disponibilidade e metadados das versões no crates.io (`cargo info`/`cargo search`) | Sim, em 2026-12-21 |
| Rust 1.98.0 e MSVC presentes | Sim (`rustc --version`, `cl.exe` localizado) |
| Build de spike com as dependências | **Não executado ainda** — Gate G0 |
| Testes de integração com ClamAV real | Não executado (sem ClamAV; Docker disponível) |
| Consistência de features do `rmcp`/`yara-x` em compilação | Não executada; confirmar no Gate G0 |
