# NETHR — Estratégia e execução de testes

> Estado em 2026-12-21: **nenhum teste existe ainda** (Fase 0). Este documento
> define o que será testado, como e com quais comandos. Resultados só são
> declarados depois de executados; nada aqui é um resultado.

## 1. Abordagem

- **TDD:** para cada comportamento novo, escrever o teste que falha (red),
  implementar o mínimo que passa (green), refatorar mantendo verde.
- **SDD:** o teste deriva da spec/ADR. Se o comportamento desejado não está
  especificado, a spec muda primeiro.
- **Sem mocks como substitutos permanentes:** protocolos externos (ClamAV)
  têm teste de protocolo com servidor fake local (rápido, determinístico) e
  teste de integração real opcional com Docker. O fake não substitui a
  validação real quando um ClamAV está disponível; a ausência do teste real é
  declarada, não escondida.
- **Fixtures, não amostras reais:** nenhum malware real no repositório.
  Fixtures são sintéticas, geradas em runtime ou derivadas do próprio binário
  de teste; a string EICAR padrão é montada em código apenas em testes.
- **Determinismo:** testes de unidade não acessam a rede, não executam
  amostras e usam diretório temporário isolado (`NETHR_HOME`/`--home`).
- **Nada de sleeps frágeis:** timeouts testados com mecanismos determinísticos
  (timeout zero/mínimo, servidor fake que não responde) ou margens generosas
  documentadas. Se um teste for instável, ele é corrigido ou marcado como
  ignorado com motivo — nunca aceito como "flaky normal".

## 2. Camadas de teste

| Camada | O que cobre | Onde roda |
|---|---|---|
| Unidade | funções puras, parsing, política de veredicto, limites, sanitização, digest de regras, config | `cargo test --lib` |
| Integração de núcleo | pipeline completo com fixtures e `NETHR_HOME` temporário; DB ida e volta | `tests/` |
| Contrato de CLI | binário `nethr` via `assert_cmd`: JSON, exit codes, stdout/stderr, `--output`, `--force`, `--fail-on` | `tests/cli_*.rs` |
| Contrato de JSON/Schema | envelope, `kind`, campos obrigatórios, `schema_version`, JSON Schema gerado | `tests/contract_*.rs` |
| Segurança/abuso | path traversal, symlink, arquivo especial, limites, ANSI/CR/NUL, HTML/Markdown/SQL injection, malformados | `tests/security_*.rs` |
| Motor YARA-X | regra EICAR, regra inválida, digest determinístico, `finding_key`, timeout determinístico | unidade integração |
| Protocolo ClamAV | servidor fake TCP/Unix (`INSTREAM`, chunking, respostas OK/FOUND/ERROR/EOF, timeout, versão) | unidade integração (Fase 2) |
| Integração real ClamAV | `clamd`/`clamscan` em container Docker com EICAR | opcional, gated por `NETHR_TEST_CLAMAV=1` (Fase 2) |
| Rules update | local, URL+checksum, ZIP malicioso, compilação falha, atomicidade, retenção | integração (Fase 2) |
| MCP | cliente real inicia `nethr mcp serve`, lista/chama ferramentas, valida JSON Schema, roots, erros, stdout limpo, EOF | integração (Fase 3) |
| Regressão de contrato | mudanças acidentais em JSON, exit codes, nomes de ferramentas | CI |

## 3. Fixtures

- **Hashes:** vetores conhecidos ("abc", arquivo vazio, chunk > 1 MiB) para
  SHA-256/SHA-1/MD5.
- **PE/ELF reais benignos:** usar `std::env::current_exe()` (o próprio
  binário de teste é um PE no Windows e ELF no Linux) para validar parsing de
  um binário real, sem versionar executáveis.
- **PE/ELF mínimos e malformados:** builders em `tests/support` geram
  cabeçalhos válidos o suficiente para os campos esperados e variantes
  truncadas/coordenadas inválidas.
- **ZIP:** gerado em runtime com a crate `zip` (entradas normais, nomes com
  `../`, caminho absoluto, entrada declarando tamanho gigante, ratio alto,
  ZIP criptografado, diretório central truncado).
- **Scripts:** textos sintéticos positivos e negativos para cada heurística.
- **EICAR:** string padrão montada em código no teste (não commitada como
  arquivo) para YARA e ClamAV.
- **Conteúdo hostil:** nomes/strings com `<script>`, `"`, `'`, `` ` ``, `|`,
  `\x1b[31m`, `\r`, `\0`, UTF-16 inválido, não-UTF8.
- Fixtures que precisem de arquivo ficam em `fixtures/` ou são geradas em
  `tempfile::tempdir()`; testes nunca escrevem no home real.

## 4. Matriz mínima de segurança (Fase 1)

| Caso | Entrada | Esperado |
|---|---|---|
| Arquivo inexistente | caminho inválido | `E_NOT_FOUND`, exit 1, JSON de erro em `--format json` |
| Diretório sem `-r` | diretório | `E_NOT_A_FILE`, exit 1 |
| Arquivo especial | pipe/socket onde aplicável | `E_NOT_A_FILE` |
| Acima de LIM-001 | arquivo que excede limite configurado para teste | `E_POLICY_MAX_FILE_BYTES`, exit 4, sem leitura completa |
| Lote acima de LIM-003 | diretório com N+1 arquivos | `E_POLICY_MAX_FILES`, exit 4, nada analisado |
| Symlink em recursão | link para fora/diretório | ignorado (não segue, não analisa) |
| Symlink explícito no MCP | link que escapa do root | `E_POLICY_PATH` |
| ADS/device path (Windows) | `file:stream`, `\\.\...` | `E_POLICY_PATH` |
| Análise truncada | arquivo > LIM-002 | limitação `ANALYSIS_BYTES_TRUNCATED`, cobertura incompleta, veredicto coerente |
| Nome com ANSI/ESC/CR/NUL | fixture com nome hostil | texto sanitizado; JSON escapa; nenhum comando de terminal emitido |
| HTML injection (Fase 2) | `<script>` em nome/string/meta de regra | HTML escapado, sem tag executável, CSP presente |
| Markdown injection | backticks/fences no conteúdo | fence externo seguro, estrutura preservada |
| SQL injection | caminho/filtro com `' OR 1=1 --` | query parametrizada; sem erro de sintaxe/execução |
| JSON de motor inválido | resposta fake malformada | `ENGINE_ERROR`, sem panic |
| Timeout de motor | fake que não responde / timeout mínimo | `ENGINE_TIMEOUT`, análise continua |
| Regra inválida | YARA com erro de sintaxe | `RULES_COMPILE_ERROR`, regras válidas seguem |
| Arquivo malformado | PE/ELF/ZIP truncados | erro de analisador + limitação, sem panic |
| Amostra não executa | qualquer fixture | nenhuma chamada a `Command`/exec na Fase 1; teste de revisão/CI |

## 5. Contratos a travar em teste

- Envelope JSON e `kind` de cada comando; `schema_version` inteiro.
- Exit codes 0/1/2/3/4 e precedência; `--fail-on` para `malicious`,
  `suspicious`, `inconclusive`.
- `stdout` contém um único documento JSON em `--format json`, mesmo em erro;
  `stderr` nunca contém o JSON de resultado.
- Ordem determinística de findings, indicadores e arquivos de lote.
- Veredicto nos cinco estados com cenários construídos (achado critical,
  medium, cobertura incompleta, sem checagem de detecção, tudo ok).
- Digest de ruleset estável; `rule_count`; `finding_key`.
- Idempotência de `report <id>` (não reanalisa; mesma saída para mesma
  análise).
- `rules update`: falha não altera `active.json`; sucesso recarrega e
  verifica digest.
- Tools MCP: nomes, schemas, `isError`, `_meta`, paginação, roots, mutação
  desligada.

## 6. Comandos

O toolchain local não está no PATH padrão; no PowerShell:

```powershell
$env:Path = "C:\Users\caosdev\.cargo\bin;$env:Path"

cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
cargo build --release --locked
```

Ferramentas de supply chain (quando instaladas; documentar a ausência se não
estiverem):

```powershell
cargo deny check
cargo audit
```

Teste opcional com ClamAV real (Fase 2, exige Docker e binário `docker`):

```powershell
$env:NETHR_TEST_CLAMAV = "1"
cargo test --test clamav_integration -- --nocapture
```

Sem `NETHR_TEST_CLAMAV`, o teste real é marcado como ignorado/skip com
mensagem; nunca falha por ausência de Docker.

Gate G0 (Fase 1) inclui medir e registrar tempo/tamanho do build das
dependências; o número real vai para `docs/RESEARCH.md`.

## 7. Cobertura e qualidade

- Cobertura não é meta isolada; os caminhos críticos (veredicto, limites,
  paths, parsing, escaping, persistência) precisam de teste direto.
- `cargo clippy -- -D warnings` e `cargo fmt --check` são parte da definição
  de pronto; avisos não são "para depois".
- Testes de performance (NFR-003) são medições registradas manualmente na
  Fase 1; benchmark automatizado (`criterion`) só entra se houver regressão
  que o justifique.
- Fuzz (ex.: `cargo-fuzz`) é recomendado para analisadores de formato em
  fase posterior; resultado/artefato de crash vira teste de regressão.

## 8. Definição de pronto para uma entrega

1. Spec/ADR atualizados antes ou junto do código.
2. Testes escritos e verdes; falha reproduzida antes da correção quando é bug.
3. `fmt`, `clippy -D warnings`, `test --locked` e `build --release --locked`
   executados e registrados.
4. Testes de segurança aplicáveis adicionados.
5. Documentação sincronizada (`README`, specs, `TECH_STACK` se dependência
   mudou, `CHANGELOG`).
6. Limitações e o que não foi verificado ditos com todas as letras.
