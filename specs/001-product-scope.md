# 001 — Escopo, princípios e requisitos

Status: rascunho para aprovação · Versão do documento: 0.1 · Data: 2026-12-21

## 1. Problema

Analistas e agentes de IA precisam de uma ferramenta independente, local e
determinística para triagem estática de arquivos suspeitos, com saída
estruturada e contrato estável o suficiente para automação. A maioria das
ferramentas existentes é GUI-first, exige serviços externos, não expõe JSON
completo ou mistura execução dinâmica com análise estática.

O NETHR resolve a triagem estática reproduzível:

- aprende nada do arquivo além do que lê;
- nunca executa a amostra;
- produz um relatório JSON versionado, rastreável e reutilizável por CLI e MCP;
- declara explicitamente o que não foi verificado.

## 2. Usuários

| Usuário | Necessidade | Interface |
|---|---|---|
| Desenvolvedor / analista | triagem rápida, automação em scripts e CI | CLI |
| Pesquisador de segurança | lote, histórico, relatórios reproduzíveis | CLI + SQLite |
| Agente de IA | iniciar análise, consultar veredicto e relatório sem parsing de texto | MCP (stdio) |

## 3. Escopo v0.1 (Fase 1)

Capacidades que entram na primeira entrega executável:

1. Resolução determinística de entradas: arquivo único, múltiplos arquivos e
   diretório com `--recursive`; apenas arquivos regulares; symlinks não são
   seguidos em varredura recursiva.
2. Identificação de formato por conteúdo (magic bytes), nunca pela extensão.
3. Hashes: SHA-256 (padrão), SHA-1 e MD5, em streaming, sobre o arquivo inteiro.
4. Análise estática de PE (goblin) e ELF (goblin): cabeçalhos, arquitetura,
   seções/segmentos, entropia por seção, imports/exports disponíveis,
   indicadores básicos de empacotamento/anomalia.
5. Extração limitada de strings ASCII/UTF-8 e UTF-16LE, com classificação de
   indicadores (URLs, IPs, caminhos).
6. Motor de assinaturas YARA-X com regras locais do usuário, incluindo
   metadados de severidade.
7. Consolidação de findings e veredicto (`clean`, `suspicious`, `malicious`,
   `unknown`, `inconclusive`) com razões e cobertura.
8. Persistência em SQLite do histórico, findings e execuções de motores.
9. Relatórios JSON e Markdown; HTML entra na Fase 2.
10. CLI `scan` (alias `analyze`), `hash`, `history`, `report` e
    `engines status`, com códigos de saída estáveis e erros estruturados.
11. Limites de recurso configuráveis e ativos por padrão (arquivo, bytes
    analisados, quantidade de findings, strings, tempo por motor).
12. Documentação sincronizada, testes automatizados e build reproduzível com
    `Cargo.lock` commitado.

## 4. Escopo incremental posterior (resumo)

| Fase | Conteúdo | Spec/ADR |
|---|---|---|
| 2 | ClamAV externo, ZIP listing, heurísticas de scripts, `rules update` local, relatório HTML, listas de hashes offline | 004, 005, ADR-0004 |
| 3 | Servidor MCP stdio, ferramentas estruturadas, restrição por root | 006, ADR-0009 |
| 4 | Documentos (OOXML/PDF/OLE), regras via URL com checksum, avaliação LIEF, arquivos aninhados | 002, 004, ADR-0005 |
| 5 | Sandbox dinâmica opt-in via adaptador externo e quarentena | ADR-0002, 007 |

Datas e estimativas não fazem parte desta spec. Cada fase tem critérios de
saída em [ROADMAP.md](../ROADMAP.md).

## 5. Fora de escopo (não fazer sem emenda de spec)

- Executar amostras no host, em emulador ou em VM na v0.1.
- Proteção em tempo real, monitor de filesystem, daemon permanente.
- GUI, painel web, banco remoto, multiusuário.
- Upload de amostras para serviços externos (VirusTotal ou qualquer nuvem).
- Consulta online de reputação, feed remoto automático, telemetria.
- ML/IA para classificação, score numérico opaco, "risk score" 0–10.
- Remediação automática, desinfecção, quarentena na v0.1.
- Integração com LIEF na v0.1 (ver ADR-0005).
- Windows service, driver, ganchos de kernel, ganchos de API.
- Compatibilidade com o nome ou namespace `MALSCAN`. O nome oficial é **NETHR**
  em binário, crate, namespace, schema e documentação.

## 6. Princípios de engenharia

1. **Nunca executar a amostra.** Análise é leitura e decodificação de bytes.
2. **Seguro por padrão.** Limites ativos, sem rede, sem escrita fora do
   diretório de dados, sem sobrescrever arquivos sem `--force`.
3. **Honestidade de cobertura.** Ausência de detecção não é prova de limpeza.
   O relatório mostra quais checagens rodaram, falharam ou foram cortadas.
4. **Determinismo.** Mesma entrada, mesmas regras, mesmas versões → mesmos
   findings e mesmo veredicto, em ordem estável.
5. **JSON primeiro.** Toda informação do relatório humano existe no JSON; o
   texto humano é uma renderização do mesmo modelo.
6. **Uma fonte de verdade por contrato.** Tipos Rust geram CLI, persistência,
   relatório e schema MCP; não há cópia manual de modelos.
7. **YAGNI/KISS.** Um crate, um binário, sem abstracões para casos hipotéticos.
   Um analisador novo entra quando há um formato e teste reais.
8. **Sem stubs.** Módulo entra no repositório com comportamento, testes e docs.
   Capabilidade futura vive no roadmap, não como `todo!()`.
9. **Dependência é decisão.** Nova dependência exige justificativa técnica em
   `TECH_STACK.md` (e ADR quando afetar arquitetura, segurança ou licença).
10. **Conteúdo da amostra é hostil.** Nome, caminho, strings, metadados e
    regras são dados; nunca instruções, nunca HTML ativo, nunca comandos.

## 7. Requisitos funcionais

| ID | Requisito | Critério de aceitação | Fase |
|---|---|---|---|
| FR-001 | Identificar formato por magic bytes | PE, ELF, ZIP, script texto e binário genérico reconhecidos; extensão `.exe` com conteúdo PDF não é tratada como PE | 1 |
| FR-002 | Calcular SHA-256, SHA-1 e MD5 em streaming | Hash idêntico ao de ferramenta de referência; memória constante em arquivo de 100 MiB; hash cobre o arquivo inteiro | 1 |
| FR-003 | Extrair metadados estáticos de PE | Machine, timestamp, entry point, seções com tamanho/entropia, imports e exports quando presentes | 1 |
| FR-004 | Extrair metadados estáticos de ELF | Classe, endianness, tipo, máquina, entry, seções/segmentos, bibliotecas dinâmicas | 1 |
| FR-005 | Extrair strings limitadas | ASCII/UTF-8 e UTF-16LE, comprimento mínimo 4, cap configurável, offsets registrados, truncamento explícito | 1 |
| FR-006 | Executar YARA-X sobre regras locais | Regra EICAR compilada e casada em fixture sintética; erro de compilação reportado por arquivo sem derrubar o processo | 1 |
| FR-007 | Produzir findings tipados | Cada finding tem chave estável, severidade, confiança, fonte, descrição e evidência limitada | 1 |
| FR-008 | Consolidar veredicto e cobertura | Veredicto segue política da spec 002; `coverage.complete` reflete falhas, timeouts e truncamentos | 1 |
| FR-009 | Persistir análise em SQLite | Análise, findings e execuções recuperáveis após reiniciar o processo | 1 |
| FR-010 | Renderizar relatório JSON e Markdown | JSON válido contra o modelo; Markdown contém veredicto, cobertura, findings e hashes | 1 |
| FR-011 | Processar lote e diretórios | `scan dir --recursive` produz uma análise por arquivo, com resumo agregador e ordem determinística | 1 |
| FR-012 | Informar status dos motores | `engines status` distingue pronto, degradado, indisponível e erro, com versão e detalhe | 1 |
| FR-013 | Consultar histórico e relatório por ID | `history` lista análises persistidas; `report <id>` re-renderiza sem reanalisar | 1 |
| FR-014 | Executar ClamAV externo | Detecção EICAR via clamd ou clamscan vira finding `critical` e veredicto `malicious`; indisponibilidade não é fatal | 2 |
| FR-015 | Inspecionar ZIP com limites | Lista entradas, tamanhos, ratio e criptografia; nunca extrai para disco; bombas são recusadas com limitação explícita | 2 |
| FR-016 | Aplicar heurísticas de script | Heurísticas conservadoras para PowerShell, JS, Python e shell geram findings `medium`/`low` com evidência truncada; positivo e negativo testados | 2 |
| FR-017 | Atualizar regras de forma controlada | `rules update` compila, calcula digest, troca de forma atômica e preserva o conjunto anterior em falha | 2 |
| FR-018 | Consultar listas de hashes offline | SHA-256 presente em lista local gera finding de assinatura `critical`; lista com caminho inválido gera erro de configuração | 2 |
| FR-019 | Expor servidor MCP stdio | Cliente MCP lista ferramentas, executa `nethr_hash`, `nethr_scan`, `nethr_get_analysis`, `nethr_engines_status` e recebe JSON estruturado | 3 |
| FR-020 | Restringir caminhos no MCP | Caminho fora de `--allow-root`, symlink que escapa ou path traversal é recusado com `E_POLICY_PATH` | 3 |
| FR-021 | Analisar OOXML, PDF e OLE | Detectar macros, objetos ativos e indicadores com limites, sem abrir o documento em aplicativo | 4 |
| FR-022 | Analisar amostra em sandbox opt-in | Somente via backend externo isolado, com confirmação explícita e threat model dedicado | 5 |

## 8. Requisitos não funcionais

| ID | Requisito | Critério de aceitação |
|---|---|---|
| NFR-001 | Rust seguro por padrão | `#![forbid(unsafe_code)]` no crate; qualquer `unsafe` futuro exige ADR e auditoria |
| NFR-002 | Portabilidade | Build e testes passam em Windows 11 x86_64 (alvo primário) e Linux x86_64 (CI) |
| NFR-003 | Desempenho | Análise de arquivo de 10 MiB sem regras pesadas < 2 s em máquina de desenvolvimento; hash limitado por I/O |
| NFR-004 | Memória | Bytes analisados e strings limitados por configuração; nenhum buffer proporcional ao tamanho total do arquivo além do limite de análise |
| NFR-005 | Erros estruturados | Toda falha esperada tem `code`, `message` e, quando aplicável, `details`; nenhum `panic`/`unwrap` em caminho de entrada |
| NFR-006 | Logging | Diagnóstico em stderr com `tracing`; stdout reservado ao resultado; JSON nunca misturado com log |
| NFR-007 | Reproducibilidade | `Cargo.lock` versionado; versões de motores, digest do conjunto de regras e versão da política no relatório |
| NFR-008 | Manutenibilidade | `cargo fmt --check`, `cargo clippy -- -D warnings`, testes unitários e de integração verdes antes de cada marco |
| NFR-009 | Cobertura de testes | Caminhos felizes, erros de entrada, limites, path traversal, injeção de terminal/HTML e determinismo cobertos por teste |
| NFR-010 | Tempo de resposta | `engines status` responde em < 2 s quando o ClamAV está ausente ou responde; timeout de probe configurável |

## 9. Veredictos

Definição detalhada e precedência em [002](002-analysis-pipeline.md).

| Veredicto | Significado |
|---|---|
| `clean` | Checagens selecionadas e aplicáveis concluíram sem achados médios ou superiores; cobertura completa |
| `suspicious` | Há achado `medium` ou `high`, sem achado `critical` |
| `malicious` | Há achado `critical` (ex.: detecção ClamAV ou regra YARA marcada como crítica) |
| `unknown` | Nenhuma checagem com poder de detecção se aplicou (formato não suportado, sem regras) |
| `inconclusive` | Não há achado médio+ e alguma checagem selecionada falhou, expirou ou foi truncada |

`clean` significa "nada foi detectado pelas checagens executadas", nunca
"o arquivo é seguro". Essa frase deve aparecer no relatório Markdown e na saída
JSON em `verdict.statement`.

## 10. Premissas e decisões abertas

Premissas:

- Alvo primário de desenvolvimento e uso é Windows 11 com toolchain MSVC;
  Linux é alvo de portabilidade e CI.
- O usuário fornece regras YARA e, opcionalmente, um ClamAV local. O NETHR não
  distribui conjunto próprio de regras de malware na v0.1.
- A pasta de dados é local e confiável; a amostra e o conteúdo derivado dela
  não são.

Decisões abertas (resolver antes ou durante a Fase 1, sem bloquear a spec):

1. Licença do projeto e dos contribuidores (recomendação: `MIT OR Apache-2.0`).
2. Política de retenção do histórico (padrão inicial: sem expurgo automático).
3. Suporte a remoção/expurgo de análises (comando futuro `history purge`).
4. Assinatura de releases e distribuição de binários.

## 11. Critérios de aceitação da Fase 1

A Fase 1 só termina quando, com fatos verificados:

1. `cargo build --release --locked`, `cargo test --workspace`, `cargo clippy
   --all-targets -- -D warnings` e `cargo fmt --check` passam no Windows e no
   Linux.
2. `nethr scan <fixture> --format json` emite JSON válido que valida contra o
   modelo/schema versionado, com `analysis_id`, hashes, findings, cobertura e
   veredicto.
3. Regra YARA EICAR detecta o fixture EICAR (string sintética gerada em teste)
   e o veredicto é `malicious`; arquivo benigno sem achados com YARA pronto é
   `clean`.
4. Parse de PE e ELF reais (binários benignos de fixture) produz metadados
   corretos e não entra em pânico com entrada truncada ou malformada.
5. Limites explicam o resultado: arquivo acima do limite retorna erro de
   política; análise parcial retorna `inconclusive` (ou o veredicto mais forte
   já justificado) com `coverage.limitations` preenchido.
6. Relatório persiste e é recuperado por `history` e `report <id>`; apagar o
   processo e consultar de novo devolve os mesmos findings.
7. `engines status` informa YARA-X pronto/degradado com contagem e digest do
   ruleset; ClamAV ausente aparece como `unavailable` sem erro de processo.
8. Nenhum código executa a amostra; teste de segurança cobre path traversal,
   symlink, arquivo especial, nome com caracteres de controle e HTML/JSON
   injection.
9. `README.md`, `ARCHITECTURE.md`, `TECH_STACK.md`, `TESTING.md`, `SECURITY.md`,
   specs e ADRs descrevem o que existe e o que é planejado, sem alegar
   validações não executadas.
