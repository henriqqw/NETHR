# NETHR — Auditoria de ambiente e pesquisa de referências

Data: 2026-12-21 · Fase: 0 (especificação) · Autor: NETHR engineering

Este documento registra o que foi verificado antes de escrever qualquer
linha de código, para que as decisões das specs e ADRs sejam rastreáveis.

## 1. Auditoria do workspace e do ambiente

| Item | Resultado |
|---|---|
| Diretório de trabalho | `D:\dev\ScannerCLI` |
| Conteúdo inicial | vazio (sem arquivos, sem `.git`) |
| Git | não inicializado; repositório local ainda não existe |
| Rust | 1.98.0 (`rustc`, `cargo`), toolchain `stable-x86_64-pc-windows-msvc`; rustup em `C:\Users\caosdev\.rustup`; binários em `C:\Users\caosdev\.cargo\bin`, ausente do PATH padrão de shells novos |
| MSVC | VS Community 2022, Build Tools 2022 e 2026 instalados; `cl.exe` 14.44 localizado; `vswhere` confirma instalação completa |
| CMake | presente (`C:\Program Files\CMake\bin\cmake.exe`); não exigido pela v0.1 |
| Docker / WSL2 | Docker Desktop e WSL com Ubuntu disponíveis; úteis para teste real do ClamAV |
| Node / Git | presentes |
| Ausentes | `clang`, `protoc`, `python`, `clamscan`, `yara`, `yara-x` |
| Ferramentas Rust instaladas | toolchain estável + alvos Android; `cargo-clippy.exe`, `cargo-fmt.exe`, `rust-analyzer.exe` presentes em `C:\Users\caosdev\.cargo\bin`; `rustup component list` não foi executado (apenas `rustup show`/`toolchain list`) |
| Acesso à web | `web_search` indisponível (sem chave de API no ambiente). Pesquisa feita por `web_fetch` direto em READMEs/API do GitHub, documentação oficial e metadados do crates.io via `cargo search`/`cargo info`; inspeção do código-fonte de crates baixados pelo Cargo (`yara-x`, `lief`, `lief-ffi`, `lief-build`) |

Consequência prática: o Gate G0 (spike de compilação) é obrigatório porque a
validação feita aqui foi de **metadados**, não de build.

## 2. Método

1. Ler o README/documentação principal de cada projeto de referência e
   resumir arquitetura, forças e limitações (análise em nível de
   documentação; não houve code review completo de cada projeto).
2. Consultar o crates.io para cada dependência candidata: versão atual,
   licença, MSRV, features.
3. Inspecionar `Cargo.toml`/`build.rs` dos crates baixados pelo Cargo quando
   havia risco de build nativo ou download em tempo de build.
4. Derivar decisões em `specs/` e `ADR/` e registrar o que ficou de fora.

## 3. Projetos de referência

### 3.1 MatrixChill/cybersafe-assistant

- **O que é:** assistente desktop de análise/diagnóstico de arquivos
  (Electron/TypeScript), com motor nativo C++, ClamAV, YARA e HashDB,
  persistência SQLite; release Windows sem assinatura e documentação própria
  de arquitetura/limitações.
- **Aproveitado:** diagnóstico de motores como cidadão de primeira classe;
  combinação ClamAV + YARA + hash DB; histórico local; documentação explícita
  de limitações e validação pendente.
- **Não copiado:** GUI Electron, superfície C++ nativa e empacotamento com
  instalador sem assinatura (risco de distribuição). O NETHR é CLI-first e
  Rust.

### 3.2 ThreatFlux/file-scanner

- **O que é:** analisador estático Rust com CLI, biblioteca e servidor MCP
  (stdio + HTTP), YARA-X, goblin, relatórios JSON/YAML, análise de PE/ELF/
  Mach-O, strings, entropia, documentos, scripts, arquivos compactados e
  pacotes.
- **Aproveitado:** núcleo compartilhado entre CLI e MCP; respostas limitadas
  e paginadas; `--allow-root` e token para HTTP; JSON como saída principal;
  separação clara entre o que roda por padrão e o que é opt-in; aviso de
  supply chain do YARA-X (patch de Wasmtime em builds de origem).
- **Não copiado:** amplitude de 17 ferramentas MCP, disassembly, análise de
  pacotes npm/Python e tabela offline de vulnerabilidades (fora do escopo da
  v0.1). O NETHR adiciona modelo de cobertura/veredicto e ClamAV externo.

### 3.3 openprx/prx-sd

- **O que é:** antivírus Rust com proteção em tempo real, quarentena
  criptografada, remediação, motor de regras (hash, YARA-X, heurística, ML),
  gui Tauri, plugins WASM, atualização de assinaturas e monitoramento de
  memória/rede.
- **Aproveitado:** pipeline em camadas com agregação de veredicto;
  atualização de assinaturas com verificação; separação de motores; ideia de
  status/estatísticas de assinaturas.
- **Não copiado:** monitoramento em tempo real, remediação, ML, DNS proxy,
  GUI, quarentena e atualização automática. Escopo grande demais para a
  v0.1 e com risco operacional alto.

### 3.4 rfxn/linux-malware-detect (LMD)

- **O que é:** scanner de malware em shell para Linux, com hashes MD5/SHA-256,
  assinaturas HEX/compostas, YARA nativo ou via ClamAV, integração ClamAV
  (clamd/clamscan/remoto com ordem de preferência), quarentena com permissão
  `000`, limpeza/restauração, monitoramento inotify, alertas e relatórios
  JSON (schema v1.2, `{schema_version, scanner, host, reports[]}`).
- **Aproveitado:** ordem de preferência de motores e fallback gracioso;
  validação de regras antes de publicar; JSON versionado; exit codes claros
  (0 sem achados, 1 erro, 2 achados); filosofia de quarentena (armazenar sem
  permissão de execução, metadados para restauração).
- **Não copiado:** implementação em shell, limpeza automática de malware,
  alertas/cron e monitoramento em tempo real. O exit code de "achado" virou
  `--fail-on` explícito (ADR-0007).

### 3.5 ctxis/CAPE (CAPEv2)

- **O que é:** sandbox de malware derivada do Cuckoo, com debugger próprio,
  ganchos de API, pacotes comportamentais, extração de config/payload e
  assinaturas YARA que disparam pacotes adicionais.
- **Aproveitado:** pipeline modular de análise, separação entre relatório
  estático e dinâmico, YARA como gatilho de análise aprofundada, importância
  de documentar o que cada pacote extrai.
- **Não copiado:** execução dinâmica, debugger, ganchos de API e gestão de
  VMs. Fase 5, via backend externo, somente com threat model próprio.

### 3.6 ogshrug/YEMU

- **O que é:** sandbox local (Linux/Windows) com QEMU/libvirt, snapshot
  limpo, rede falsa/isolada, coleta de comportamento, Volatility, Suricata,
  Sigma, capa, scoring 0–100, calibração com corpus, export STIX/MISP e
  relatórios; parsers rodam em processo restrito no host; threat model
  documentado.
- **Aproveitado:** tratar saída de guest/amostra como hostil; limites e
  status explícitos (`completed`, `failed`, `timeout`, `interrupted`);
  "ausência de dados" é diferente de "limpo"; calibração só com corpus;
  parser hostil em processo isolado; regras de atualização com pin,
  checksum e troca atômica; HTML autocontido com CSP.
- **Não copiado:** orquestração de VMs, fake internet, dump de memória,
  scoring numérico sem corpus próprio, rede real. A v0.1 não executa nada.

### 3.7 cooknoah/maat

- **O que é:** CLI Python de triagem estática de Office, PE e PDF, com YARA
  opcional, consulta de hash no VirusTotal, score 0–10 e relatório HTML
  autocontido; fixtures sintéticas geradas em runtime.
- **Aproveitado:** análise por formato com relatório simples e legível;
  relatório HTML autocontido; fixtures sintéticas em vez de malware real;
  degradação explícita quando uma dependência opcional falta.
- **Não copiado:** consulta VirusTotal/upload, score sem calibração e
  dependências Python. A ausência de YARA no maat vira "unavailable" no
  relatório; no NETHR isso é modelado como cobertura.

## 4. Validação da stack (metadados em 2026-12-21)

| Crate | Versão resolvida | MSRV | Licença | Achado relevante |
|---|---|---|---|---|
| `yara-x` | 1.25.0 | 1.95.0 | BSD-3-Clause | Rust puro; features default incluem módulos PE/ELF/hash/zip etc.; `wasmtime` 48.0.10 é dependência não opcional em alvos não-WASM; `generate-proto-code` usa `protobuf-codegen`/`protobuf-parse` (sem `protoc`); `Scanner::set_timeout` existe em `blocks.rs` |
| `rmcp` | 3.16.0 | 1.88 | Apache-2.0 | SDK oficial; features `server`, `transport-io`, `server-side-http`/`transport-streamable-http-server` disponíveis; default inclui `chrono`, `macros`, `server`, `skill-digest` |
| `lief` | 1.0.0 | 1.85.0 | Apache-2.0 | Bindings oficiais; depende de `lief-ffi` → `lief-build` (usa `reqwest`), ou seja, download de artefatos no build → adiado (ADR-0005) |
| `rusqlite` | 0.44.0 | — | MIT | `bundled` compila SQLite C; requer compilador C |
| `goblin` | 0.10.7 | — | MIT | PE/ELF/Mach-O em Rust puro |
| `clap` | 4.6.10 | — | MIT/Apache-2.0 | — |
| `serde` / `serde_json` | 1.0.230 / 1.0.157 | — | MIT/Apache-2.0 | — |
| `tokio` | 1.55.0 | — | MIT | usado só no MCP |
| `zip` | 9.10.0 | — | MIT | Fase 2 |
| `ureq` | 3.6.0 | — | MIT/Apache-2.0 | Fase 2 (`rules update` HTTPS) |
| `schemars` | 1.2.3 | — | MIT | JSON Schema |
| `chrono` | 0.4.46 | — | MIT/Apache-2.0 | — |
| `uuid` | 1.29.3 | — | Apache-2.0/MIT | — |
| `toml` | 1.2.3 | — | MIT/Apache-2.0 | — |
| `directories` | 6.0.0 | — | MIT/Apache-2.0 | — |
| `tracing` / `tracing-subscriber` | 0.1.45 / 0.3.24 | — | MIT | — |
| `thiserror` | 2.0.21 | — | MIT/Apache-2.0 | — |
| `regex` | 1.13.2 | — | MIT/Apache-2.0 | — |
| `sha2` / `sha1` / `md-5` | 0.11.3 / 0.11.0 / 0.11.0 | — | MIT/Apache-2.0 | — |
| `infer` | 0.22.0 | — | MIT | — |
| `tempfile` / `assert_cmd` / `predicates` | 3.27.0 / 2.2.2 / 3.1.4 | — | MIT/Apache-2.0 | dev |

Notas de pesquisa:

- Busca por `nethr` no crates.io não retornou pacote existente (nome livre no
  índice consultado); ainda assim, o foco é o binário/crate local.
- `web_search` não estava disponível; não houve varredura ampla de blogs ou
  comparativos. As fontes foram os próprios projetos, a documentação oficial
  e os metadados do registro.
- Nenhum build de dependência foi executado; ver Gate G0.

## 5. Riscos identificados e tratamento

| Risco | Impacto | Tratamento |
|---|---|---|
| `yara-x` + `wasmtime` aumentam tempo/tamanho de build e trazem avisos transitivos | build lento, exposição a CVE | lockfile, auditoria no CI, monitoramento de avisos; patch/vendor só se necessário e com ADR (precedente ThreatFlux) |
| `lief-build` baixa artefatos nativos no build | build não reprodutível/offline, supply chain | LIEF adiado; goblin em Rust puro na v0.1 |
| ClamAV GPL-2.0 | licenciamento | integração externa por protocolo/processo; sem link |
| ClamAV ausente no ambiente | cobertura parcial | status `unavailable`, fallback `auto`, testes com servidor fake e Docker opcional |
| Parsers de formatos complexos (PE/ELF/ZIP/PDF) | crash/DoS | Rust seguro, limites, testes de truncamento/malformidade, fuzz futuro |
| `wasmtime`/`yara-x` MSRV alto (1.95) | restringe toolchain | documentado; toolchain local 1.98 |
| Pesquisa limitada a READMEs | decisões podem ignorar detalhes de implementação | spike G0 e revisão de código dos crates/refs antes de adotar padrões específicos |
| `rusqlite` bundled exige compilador C | build em ambientes sem MSVC | MSVC já é requisito do alvo Windows; documentado em TECH_STACK |

## 6. Conclusões

- A stack Rust atende ao escopo com licenças permissivas, exceto ClamAV, que
  permanece externo.
- O desenho do ThreatFlux file-scanner (CLI+MCP compartilhando núcleo,
  respostas limitadas, roots) é a referência mais próxima do produto; o
  YEMU contribui mais para disciplina de limites/threat model do que para
  execução dinâmica, que fica fora da v0.1.
- A principal validação pendente é compilar e testar as dependências no
  Gate G0, antes de escrever os módulos da Fase 1.
