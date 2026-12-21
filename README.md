# NETHR

Motor independente de análise estática de malware, CLI-first, em Rust, com
JSON estruturado e integração MCP planejada.

> **Estado: Fase 0 — especificação.** Não há código, binário ou release
> ainda. Os comandos e exemplos abaixo são o contrato planejado (specs e
> ADRs), não funcionalidades implementadas. O que existe neste repositório
> são documentos. O primeiro passo de implementação é o Gate G0
> ([ROADMAP.md](ROADMAP.md)).

## O que o NETHR é

- Ferramenta local e não interativa para triagem estática de arquivos:
  identificação de formato, hashes, metadados PE/ELF, strings e YARA-X na
  Fase 1; ClamAV externo, ZIP, heurísticas de script e `rules update` na
  Fase 2.
- **CLI com JSON de primeira classe:** `schema_version`, erros estruturados,
  exit codes estáveis, stdout reservado ao resultado.
- **AI-native:** servidor MCP (stdio) com ferramentas tipadas para agentes
  iniciarem análises, consultarem veredictos/relatórios e o status dos
  motores sem parsear texto.
- **Sem execução de amostra:** não há sandbox dinâmica na v0.1; sandbox futura
  será opt-in via backend externo isolado.
- **Honesto sobre cobertura:** todo relatório mostra o que rodou, o que falhou
  e o que foi truncado.

## O que o NETHR não é

- Antivírus/EDR em tempo real, GUI, serviço de fundo ou plataforma de
  gerenciamento.
- Sandbox dinâmica na v0.1.
- Garantia de segurança: `clean` significa "nada foi detectado pelas checagens
  executadas", nunca "este arquivo é seguro".
- Serviço de nuvem, upload de amostras, telemetria ou consulta automática de
  reputação.

## Veredictos

| Veredicto | Significado |
|---|---|
| `clean` | checagens selecionadas concluíram, com cobertura completa, sem achados médios ou superiores |
| `suspicious` | achado `medium`/`high`, sem `critical` |
| `malicious` | achado `critical` (ex.: detecção ClamAV, regra YARA crítica) |
| `unknown` | nenhuma checagem com poder de detecção se aplicou |
| `inconclusive` | alguma checagem selecionada falhou, expirou ou foi truncada, sem achado médio+ |

Política completa em [specs/002](specs/002-analysis-pipeline.md) §6.

## Exemplos de CLI (planejados)

```text
nethr scan sample.bin --format json
nethr scan samples/ --recursive --format markdown --output report.md
nethr scan sample.bin --fail-on malicious
nethr hash sample.bin --algorithms sha256,sha1,md5 --format json
nethr history --limit 20 --format json
nethr report <analysis_id> --format html --output report.html
nethr engines status --format json
nethr rules update --from https://example.invalid/rules.zip --sha256 <hex>
nethr mcp serve --allow-root ./samples
```

Contrato completo (flags, JSON, erros, códigos de saída):
[specs/003](specs/003-cli-contract.md) e [specs/006](specs/006-mcp-contract.md).

## Como foi desenhado

```
entrada → política de caminho/limites → identificação por conteúdo → hashes
        → analisadores estáticos (PE/ELF/strings; depois ZIP/scripts/documentos)
        → motores (YARA-X; depois ClamAV/hashlist)
        → veredicto + cobertura → SQLite (snapshot) → JSON/Markdown/HTML/texto
```

Um único crate Rust (lib + bin), núcleo síncrono, adaptadores finos de CLI e
MCP. Detalhes em [ARCHITECTURE.md](ARCHITECTURE.md).

## Documentação

| Documento | Conteúdo |
|---|---|
| [ARCHITECTURE.md](ARCHITECTURE.md) | módulos, fluxos, fronteiras, extensão |
| [TECH_STACK.md](TECH_STACK.md) | versões, MSRV, licenças, justificativas e o que ainda não foi compilado |
| [ROADMAP.md](ROADMAP.md) | fases incrementais, Gate G0 e critérios de saída |
| [TESTING.md](TESTING.md) | estratégia, matriz de segurança, comandos e fixtures |
| [SECURITY.md](SECURITY.md) | threat model resumido e relato de vulnerabilidades |
| [CONTRIBUTING.md](CONTRIBUTING.md) | fluxo SDD/TDD, padrões e regras |
| [AGENTS.md](AGENTS.md) | instruções para agentes de IA que trabalham no projeto |
| [CHANGELOG.md](CHANGELOG.md) | histórico de mudanças |
| [specs/](specs/README.md) | requisitos e contratos normativos |
| [ADR/](ADR/README.md) | decisões arquiteturais |
| [docs/RESEARCH.md](docs/RESEARCH.md) | auditoria do ambiente, referências e validação de metadados |

## Requisitos de desenvolvimento

- Rust **1.95+** (local atual: 1.98.0; toolchain em
  `C:\Users\caosdev\.cargo\bin`, fora do PATH padrão).
- MSVC Build Tools (compilador C para o SQLite embutido via `rusqlite`).
- ClamAV é opcional e externo (Fase 2), instalado pelo operador.
- Docker é opcional para o teste de integração real do ClamAV.

## Roadmap

Fase 0 (especificação) concluída como rascunho. Em seguida: Gate G0 (spike de
compilação), Fase 1 (núcleo estático + YARA-X + SQLite + CLI), Fase 2
(ClamAV, ZIP, scripts, regras, HTML), Fase 3 (MCP), Fase 4 (documentos/LIEF),
Fase 5 (sandbox/quarentena). Detalhes e critérios em [ROADMAP.md](ROADMAP.md).

## Licença

A definir antes da Fase 1. Recomendação registrada: `MIT OR Apache-2.0`.
