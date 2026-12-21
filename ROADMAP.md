# NETHR — Roadmap incremental

Estado em 2026-12-21: **Fase 0 (especificação) concluída como rascunho para
aprovação**. Nenhum código foi escrito. Sem datas; cada fase termina com
critérios verificáveis e só começa com a anterior aceita.

Legenda de tamanho: S (pequeno), M (médio), L (grande) — esforço relativo, não
prazo.

## Fase 0 — Auditoria, pesquisa e especificação · S · concluída (rascunho)

Entregas:

- `docs/RESEARCH.md` (auditoria + referências + validação de metadados).
- `specs/001..007` (escopo, pipeline/veredicto, CLI, motores/regras,
  persistência/relatórios, MCP, segurança/limites).
- `ADR/0001..0011`, `ARCHITECTURE.md`, `TECH_STACK.md`, `ROADMAP.md`,
  `TESTING.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `README.md`,
  `AGENTS.md`.

Critério de saída: revisão/aprovação de Zyon nas decisões abertas (licença,
retenção) e nas specs. Nenhuma linha de código de produção.

## Gate G0 — Spike de compilação da stack · S

Objetivo: provar que a stack resolve, compila e roda no Windows com o
toolchain atual antes de projetar módulos em cima dela.

Tarefas:

1. `cargo init --name nethr` com edição 2024, `rust-version = "1.95"`,
   `#![forbid(unsafe_code)]`.
2. Adicionar somente as dependências da Fase 1 de `TECH_STACK.md`.
3. Compilar esqueleto mínimo (vazio de lógica) com `yara-x`, `rusqlite`
   bundled, `goblin`, `clap`; rodar um teste que compila uma regra YARA
   trivial e casa um byte; abrir/fechar SQLite em memória.
4. Medir tempo/tamanho de build e confirmar que `protoc`/`clang` não são
   necessários.
5. Registrar os resultados reais em `docs/RESEARCH.md` (seção de validação de
   build) e atualizar `TECH_STACK.md`.

Critério de saída: `cargo build --release --locked` e teste mínimo passam;
tempo/tamanho registrados; problemas de feature/versão resolvidos ou
documentados com ADR. Se `yara-x` ou `rusqlite` inviabilizarem o build,
reavaliar ADR-0003/0006 antes de prosseguir.

## Fase 1 — Núcleo estático v0.1 · L

Entregas funcionais (FR-001..FR-013, CLI §3.1–3.5):

1. `domain` + `config` + `security` (limites, paths, sanitização).
2. Identificação por conteúdo, hashes em streaming, strings, PE/ELF (goblin).
3. Motor YARA-X com carga de regras locais, digest e timeout.
4. Política de veredicto v1 + cobertura/limitações.
5. SQLite: schema v1, migração, gravação transacional, snapshot + índices.
6. Renderizadores JSON, Markdown e texto.
7. CLI: `scan`/`analyze`, `hash`, `history`, `report`, `engines status`;
   exit codes; erros estruturados; `--output` atômico.
8. Testes unitários/integração/segurança da `TESTING.md` aplicáveis à fase.

Fora da Fase 1: ClamAV, ZIP, scripts, HTML, `rules update`, MCP.

Critério de saída: todos os itens de `specs/001` §11, com comandos e
resultados reais registrados no relatório da fase (não apenas "compila").
Atualizar README (estado real + comandos), `ARCHITECTURE` (se mudar),
`TECH_STACK`, `CHANGELOG`.

## Fase 2 — Motores externos, regras e arquivos compactados · M

Entregas:

1. Motor ClamAV (clamd INSTREAM + clamscan stdin), status e timeout; testes
   com servidor fake e teste Docker opcional com EICAR.
2. Motor `hashlist` offline com validação de formato.
3. Analisador ZIP somente leitura com guardas `LIM-009`; sem extração.
4. Heurísticas de scripts (PowerShell/JS/shell) conservadoras e testadas.
5. Relatório HTML autocontido com CSP e escaping.
6. `rules update` local (DIR) e remoto (HTTPS + SHA-256 + ZIP seguro),
   instalação versionada/atômica, retenção de 3 conjuntos, `rule_sets`.
7. Extração de indicadores (URL/IP/caminhos) com limites e testes.
8. Atualizar spec 003 se `rules update`/formatos exigirem ajustes (antes de
   codar).

Critério de saída: FR-014..FR-018; EICAR detectado por YARA-X e ClamAV;
nenhuma extração para disco; testes de path traversal/zip bomb/checksum
inválido/atomicidade passam; HTML passa nos testes de injeção; status dos
motores correto com ClamAV ausente/presente/em erro.

## Fase 3 — Integração MCP · M

Entregas:

1. `nethr mcp serve` via `rmcp`/stdio, com `--allow-root` obrigatório.
2. Ferramentas `nethr_scan`, `nethr_hash`, `nethr_get_analysis`,
   `nethr_list_analyses`, `nethr_report`, `nethr_engines_status`;
   `nethr_rules_update` somente com `--allow-mutations`.
3. Envelope estruturado + `content` JSON + `isError` + `_meta` de conteúdo
   não confiável; paginação de findings; limite de relatório.
4. Política de caminhos no MCP (canonicalização, roots, ADS, device paths,
   symlinks), serialização de varreduras.
5. Testes de contrato com cliente MCP real (subprocesso), incluindo stdout
   limpo, erros, desligamento e concorrência.
6. `AGENTS.md` atualizado com o uso real das ferramentas.

Critério de saída: FR-019/FR-020; todos os testes de contrato da spec 006;
`nethr mcp serve` funciona com um cliente MCP real (ex.: o cliente daqui) num
root de fixtures; nenhum caminho fora do root é lido.

Fora da Fase 3: HTTP/Streamable HTTP (ADR próprio depois, com loopback,
token, roots).

## Fase 4 — Documentos, análise profunda e regras remotas avançadas · L

Entregas possíveis, cada uma com spec própria antes de codar:

1. OOXML (macro), PDF (objetos ativos), OLE (streams) com limites e sem
   abrir aplicativos.
2. Varredura de entradas internas de ZIP (sem extração para disco).
3. Spike LIEF: build offline, campos extras, decisão registrada em ADR;
   adoção opcional atrás de feature.
4. `rules update` com múltiplas origens/rollback explícito, se houver caso
   real.
5. Avaliação de corpus benigno/malicioso para calibrar heurísticas e
   eventualmente (só então) discutir score.

Critério de saída: definido por spec de cada entrega; nenhuma entra sem
testes de malformidade/limites e documentação.

## Fase 5 — Sandbox dinâmica opt-in e quarentena · XL

Somente com ADR + threat model dedicados e operação isolada já disponível:

1. Adaptador para backend externo de sandbox (ex.: API de sandbox dedicada)
   com rede off por padrão, snapshot limpo, timeout/kill e relatório
   separando estático/dinâmico.
2. Quarentena explícita: cópia com permissões restritas, nome por SHA-256,
   metadados de origem, restauração explícita.
3. Testes de falha: backend fora do ar, timeout, vazamento de processo,
   tentativa de caminho inválido.

Critério de saída: spec e ADR aprovados; nada disso existe como stub antes
da fase.

## Riscos de sequenciamento

- **Gate G0** é bloqueante: se a compilação de `yara-x`/`rusqlite` não for
  viável no ambiente, a stack é reavaliada antes da Fase 1.
- **Fase 2** depende de um ClamAV instalado para o teste de integração real;
  o teste fake cobre o protocolo, o Docker cobre o motor real quando
  disponível. Sem ClamAV, a fase pode ser aceita com o teste real marcado
  como pendente e documentado — nunca silenciado.
- **MCP (Fase 3)** depende de `rmcp` e do runtime Tokio confinados ao módulo;
  se o SDK exigir um padrão diferente, ajustar spec 006 antes do código.
- **Escopo**: qualquer item fora destas fases exige conversa explícita e
  atualização do roadmap/spec.
