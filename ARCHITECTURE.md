# NETHR — Arquitetura

> Estado: **especificação aprovada para implementação (Fase 0)**. Nenhum
> módulo de código existe ainda. Este documento descreve a arquitetura
> planejada e as regras que a implementação deve seguir; o que está previsto
> para fases futuras está marcado como tal.

## 1. Visão em uma frase

Um núcleo síncrono de triagem estática que transforma bytes de um arquivo em
um relatório tipado, com veredicto e cobertura, exposto por dois adaptadores
finos: CLI e MCP.

## 2. Princípios estruturais

1. **Um núcleo, dois adaptadores.** CLI e MCP chamam os mesmos casos de uso.
   Nenhuma regra de análise ou veredicto mora em `cli` ou `mcp`.
2. **Dados antes de efeitos.** O pipeline produz um modelo tipado
   (`AnalysisReport`) antes de qualquer renderização/persistência. JSON,
   Markdown, HTML, texto e saída MCP derivam desse modelo.
3. **Análise ≠ assinatura.** Analisadores estáticos extraem fatos e
   anomalias; motores de assinatura comparam com regras/assinaturas. Ambos
   produzem o mesmo tipo `Finding`.
4. **Limites como parte do resultado.** Truncamentos e falhas de motor viram
   `coverage.limitations`, não exceções silenciosas.
5. **Sem execução.** Não há caminho de código que execute a amostra
   ([ADR-0002](ADR/0002-static-first-no-execution.md)).
6. **Fronteiras explícitas.** Dependências entre módulos apontam para dentro
   (`cli`/`mcp` → `app` → `domain`/portas; infraestrutura implementa portas).

## 3. Camadas e módulos

```
┌───────────────────────────────┐  ┌───────────────────────────────┐
│ cli (clap, render texto)      │  │ mcp (rmcp, stdio)             │
└───────────────┬───────────────┘  └───────────────┬───────────────┘
                │                                  │
                ▼                                  ▼
┌───────────────────────────────────────────────────────────────────┐
│ app — casos de uso síncronos: ScanService, HashService,           │
│ HistoryService, ReportService, EngineService, RulesService        │
└──────┬───────────────┬───────────────┬───────────────┬────────────┘
       ▼               ▼               ▼               ▼
┌────────────┐  ┌────────────┐  ┌────────────┐  ┌────────────────────┐
│ analysis   │  │ engines    │  │ verdict    │  │ storage / report   │
│ identify   │  │ yara_x     │  │ policy     │  │ sqlite, json/md/   │
│ hash       │  │ clamav     │  │ coverage   │  │ html/text          │
│ pe / elf   │  │ hashlist   │  │ reasons    │  │                    │
│ strings    │  └────────────┘  └────────────┘  └────────────────────┘
│ zip/script │
└────────────┘
       ▲               ▲               ▲               ▲
       └───────────────┴───────┬───────┴───────────────┘
                               │
                    ┌──────────┴──────────┐
                    │ domain — tipos puros│
                    │ Finding, Verdict,   │
                    │ AnalysisReport,     │
                    │ FormatId, Error     │
                    └─────────────────────┘
     transversais: config · security (limites, paths, sanitização) · logging
```

| Módulo | Responsabilidade | Depende de |
|---|---|---|
| `domain` | tipos puros e enums de contrato (`Finding`, `Severity`, `Verdict`, `AnalysisReport`, `EngineStatus`, `NethrError`); sem I/O | — |
| `analysis` | identificação de formato, hash em streaming, extração de metadados/indicadores, analisadores PE/ELF/strings e, em fases seguintes, ZIP/script/documentos | `domain`, `security` |
| `engines` | contrato de motor + implementações YARA-X, ClamAV (Fase 2), hashlist (Fase 2); compilação/carga de regras | `domain`, `security` |
| `verdict` | política versionada de veredicto e consolidação da cobertura | `domain` |
| `report` | renderizadores JSON (via serde), Markdown, HTML (Fase 2), texto; escaping/sanitização | `domain` |
| `storage` | SQLite: schema, migrações, gravação transacional, consultas de histórico | `domain` |
| `security` | parsing/validação de limites, política de caminhos, sanitização de terminal, guardas de arquivo | `domain` |
| `config` | TOML, env, defaults, resolução de home; validação de chaves | `security`/`domain` tipos de config |
| `app` | orquestração dos casos de uso; seleção de motores; composição; nenhum clap/serde de apresentação | módulos acima |
| `cli` | definição clap, mapeamento de erro → exit code, renderização em stdout, `--output` | `app`, `report`, `storage` (só composição) |
| `mcp` | `rmcp` server, validação de roots, chamadas via `spawn_blocking`, serialização de varreduras | `app`, `security` |

Regras de dependência:

- `domain` não importa nenhum outro módulo interno e não faz I/O.
- `analysis` e `engines` não importam `storage`, `report`, `cli` ou `mcp`.
- `cli` e `mcp` não duplicam regra de negócio; apenas validam entrada de
  transporte, chamam `app` e formatam a saída.
- `mcp` é o único módulo que depende de Tokio; o restante é síncrono.

## 4. Fluxo de uma análise

```
entrada (caminho)
  → security::resolve (regular? dentro do limite? política de path?)
  → analysis::identify (conteúdo, não extensão)
  → analysis::hash (SHA-256/SHA-1/MD5 em streaming)
  → analysis::analyzers[formato] (lê até LIM-002 bytes)
  → engines::selected (YARA-X; ClamAV/hashlist em Fase 2)
  → verdict::consolidate (findings + cobertura → veredicto + razões)
  → storage::save (transação única; snapshot JSON + índices)   [se não --no-store]
  → report::render (texto | JSON | Markdown | HTML)
```

Detalhes normativos em [specs/002](specs/002-analysis-pipeline.md) e
[specs/003](specs/003-cli-contract.md). O orquestrador (`app::ScanService`)
recebe dependências por composição (motores construídos a partir da config) e
não conhece clap, SQLite ou rmcp.

### 4.1 Seleção de motores

`--engines auto|none|LIST` é resolvido em `app`:

- `auto`: motores habilitados que o probe reporta disponíveis.
- `none`: lista vazia.
- `LIST`: exatamente os nomeados; indisponível vira limitação.

Cada motor produz uma entrada de `coverage.checks`; o veredicto é calculado
por `verdict` sem conhecer implementações concretas.

### 4.2 Erros

`NethrError` (em `domain`) carrega `code`, `message`, `details` e a classe de
saída (operacional/uso/política). `cli` mapeia para exit codes 1/2/4 e para o
envelope JSON de erro. `mcp` mapeia para `CallToolResult { isError: true }`.
Erros inesperados viram `E_INTERNAL` com log em stderr; nenhum backtrace em
stdout.

### 4.3 Concorrência

- CLI: um processo, um fluxo, síncrono.
- MCP: Tokio para o transporte; cada chamada de caso de uso roda em
  `spawn_blocking`. Varreduras são serializadas por um semáforo/mutex; hash e
  consultas podem rodar em paralelo. SQLite usa `busy_timeout`; escritas são
  curtas e transacionais.
- Sem pool de threads custom no núcleo na v0.1; paralelismo de lote fica
  para quando houver medição que o justifique (YAGNI).

## 5. Extensibilidade

### 5.1 Novo analisador de formato

1. Spec/atualização de 002 (formato, campos, limites, findings, testes).
2. Tipo de saída em `domain` + função em `analysis` com o mesmo contrato
   (`analyze(&[u8]) -> Result<AnalyzerOutput, AnalyzerError>` ou equivalente).
3. Regra de identificação por conteúdo e registro no despachante.
4. Testes: fixture benigna, truncada, malformada, limite e determinismo.
5. Nenhuma dependência de motor ou storage dentro do analisador.

### 5.2 Novo motor de assinatura

1. Implementar o contrato de motor em `engines` (probe, scan, describe).
2. Mapear saída bruta para `Finding` conforme spec 002 §5.
3. Registrar nome estável, seleção e status; testes de contrato e de falha
   (timeout, erro, indisponível).
4. Nunca executar a amostra nem mover parsing de saída para `cli`/`mcp`.

### 5.3 Novo renderizador

Implementar contra o modelo `AnalysisReport`; nunca reconsultar banco ou
reler amostra. Escaping é responsabilidade do renderizador; teste de
injection obrigatório.

## 6. Estrutura planejada do repositório

```
ScannerCLI/                      (nome do diretório local; produto: NETHR)
├── Cargo.toml                   (Fase 1)
├── Cargo.lock                   (Fase 1; commitado)
├── src/
│   ├── main.rs                  (binário nethr)
│   ├── lib.rs                   (#![forbid(unsafe_code)])
│   ├── cli/
│   ├── app/
│   ├── domain/
│   ├── analysis/
│   ├── engines/
│   ├── verdict/
│   ├── storage/
│   ├── report/
│   ├── config/
│   ├── security/
│   └── mcp/
├── tests/                       (integração CLI, contrato JSON/MCP, segurança)
├── fixtures/                    (arquivos sintéticos gerados/commitados)
├── schemas/                     (JSON Schema gerado, Fase 1/3)
├── specs/                       (esta especificação)
├── ADR/
├── docs/                        (pesquisa, guias internos)
├── README.md
├── AGENTS.md
├── ARCHITECTURE.md
├── TECH_STACK.md
├── TESTING.md
├── SECURITY.md
├── CONTRIBUTING.md
├── CHANGELOG.md
└── ROADMAP.md
```

Nenhum diretório de código vazio é criado antes da fase correspondente:
módulos entram junto com implementação, testes e documentação.

## 7. Decisões que moldam a arquitetura

- [ADR-0001](ADR/0001-modular-monolith-single-crate.md) — monolito modular
- [ADR-0002](ADR/0002-static-first-no-execution.md) — estático primeiro
- [ADR-0003](ADR/0003-yara-x-engine.md) — YARA-X em processo
- [ADR-0004](ADR/0004-clamav-external-engine.md) — ClamAV externo
- [ADR-0005](ADR/0005-binary-parsing-pure-rust-lief-deferred.md) — goblin;
  LIEF adiado
- [ADR-0006](ADR/0006-sqlite-rusqlite.md) — SQLite + snapshot
- [ADR-0007](ADR/0007-json-first-cli-contract.md) — contrato JSON-first
- [ADR-0008](ADR/0008-verdict-model.md) — veredicto com cobertura
- [ADR-0009](ADR/0009-mcp-rmcp-stdio-first.md) — MCP stdio com roots
- [ADR-0010](ADR/0010-archive-handling.md) — archives sem extração
- [ADR-0011](ADR/0011-config-and-paths.md) — home/config/escrita atômica
