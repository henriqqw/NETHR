# 002 — Pipeline de análise, findings e veredicto

Status: rascunho para aprovação · Versão do documento: 0.1 · Data: 2026-12-21

Contrato canônico do que acontece entre "um caminho de arquivo" e "um relatório
com veredicto". Limites numéricos são definidos em
[007](007-security-and-limits.md); aqui eles são referenciados por `LIM-xxx`.

## 1. Estágios

O orquestrador executa os estágios nesta ordem. Falha em estágio não fatal é
registrada em `coverage.limitations` e a execução continua quando faz sentido.

| # | Estágio | Entrada | Saída | Falha é fatal? |
|---|---|---|---|---|
| 1 | Resolver entrada | caminho(s) | lista ordenada de arquivos | Sim, se nada puder ser analisado |
| 2 | Checagens de política | metadados do arquivo | aceito / recusado | Sim, se recusado (`E_POLICY_*`) |
| 3 | Abrir e identificar | handle somente leitura | formato + tamanho + MIME estimado | Não: `unknown` |
| 4 | Hash | handle / stream | sha256, sha1, md5 | Sim, se E/S falhar |
| 5 | Analisadores estáticos | bytes limitados (LIM-002) | metadados, indicadores, findings | Não |
| 6 | Motores de assinatura | handle, caminho, regras | findings de assinatura | Não |
| 7 | Consolidação | findings + execuções | veredicto + razões + cobertura | — |
| 8 | Persistência | relatório tipado | `analysis_id` | Por padrão sim (`E_STORAGE`); `--no-store` pula |
| 9 | Renderização | relatório tipado | JSON / Markdown / HTML / texto | Sim, só para o formato pedido |

Regras:

- O arquivo é aberto uma vez para leitura. O hash lê o arquivo inteiro em
  streaming. Analisadores estáticos leem no máximo `LIM-002` bytes a partir do
  início; motores de assinatura recebem o arquivo completo quando a API permite
  (YARA-X) ou o stream completo (ClamAV), respeitando `LIM-001`.
- Nenhum byte da amostra é executado, interpretado por shell ou entregue a um
  aplicativo externo.
- O orquestrador é síncrono e independente de CLI/MCP/serialização. A camada
  MCP o chama via `spawn_blocking`; a CLI chama diretamente.

## 2. Ordem determinística

- Entradas de lote são ordenadas por caminho relativo final antes da execução
  (ordem lexicográfica por componente de caminho, independente de locale).
- Findings são ordenados por: severidade (critical > high > medium > low > info),
  depois `source.type`, `code`, `finding_key`.
- Indicadores são ordenados por `(kind, value, offset)`.
- `created_at`, `analysis_id` e durações são metadados e não participam da
  ordenação nem do determinismo do conteúdo analítico.

## 3. Identificação de formato

Detecção por conteúdo. A extensão pode ser usada apenas como dica secundária
para escolher o rótulo de script depois de confirmado conteúdo textual.

| `format.id` | Regra de conteúdo | Analisador específico |
|---|---|---|
| `pe` | assinatura `MZ` e assinatura `PE\0\0` no offset apontado por `e_lfanew`, dentro dos limites | `pe` |
| `elf` | assinatura `\x7fELF` | `elf` |
| `zip` | assinatura de local file header, central directory ou empty archive | `zip` (Fase 2) |
| `pdf` | `%PDF-` nos primeiros 1024 bytes | `pdf` (Fase 4) |
| `ole` | assinatura D0 CF 11 E0 A1 B1 1A E1 | `ole` (Fase 4) |
| `script.powershell` \| `script.javascript` \| `script.python` \| `script.shell` \| `script.batch` | conteúdo textual + shebang/marcadores do idioma ou extensão conhecida como dica | `script` (Fase 2) |
| `text` | conteúdo majoritariamente textual legível, sem formato reconhecido | `strings` |
| `binary` | nenhum dos acima | `strings` |

`format.mime` é estimado (tabela estática inicial, sem dependência de base
externa); `format.description` é texto curto determinístico. Um executável PE
com extensão `.txt` continua sendo `pe`. A extensão original é preservada em
`sample.file_name`.

Se o cabeçalho de um formato reconhecido estiver truncado ou malformado, o
analisador retorna erro de análise (não pânico), registra limitação e adiciona
finding `format.malformed_<formato>` com severidade `low`.

## 4. Modelo de dados

### 4.1 Finding

```json
{
  "finding_key": "yara:Exploit.EICAR_Test",
  "category": "signature",
  "severity": "critical",
  "confidence": "high",
  "title": "YARA rule matched: Exploit.EICAR_Test",
  "description": "Rule declared severity critical via metadata nethr_severity.",
  "source": {
    "type": "yara",
    "name": "yara-x",
    "version": "1.25.0",
    "rule": "Exploit.EICAR_Test",
    "rule_namespace": "default"
  },
  "tags": ["eicar"],
  "evidence": [
    {
      "kind": "match",
      "label": "matched string",
      "value": "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
      "offset": 0,
      "truncated": false
    }
  ]
}
```

Campos:

| Campo | Tipo | Regra |
|---|---|---|
| `finding_key` | string | único na análise; `<source.type>:<code>` (ex.: `yara:<rule_identifier>`, `clamav:<signature>`, `pe:<code>`) |
| `category` | enum | `signature`, `heuristic`, `format_anomaly`, `metadata` |
| `severity` | enum | `info`, `low`, `medium`, `high`, `critical` |
| `confidence` | enum | `low`, `medium`, `high` |
| `title` | string | curto, determinístico, sem conteúdo da amostra não sanitizado |
| `description` | string | explica o achado; nunca instrui o leitor a executar algo |
| `source.type` | enum | `yara`, `clamav`, `hashlist`, `pe`, `elf`, `zip`, `script`, `strings`, `document` |
| `source.name` | string | nome do analisador/motor (`yara-x`, `clamav`, `pe`, `elf`…) |
| `source.version` | string ou null | versão do motor quando aplicável |
| `source.rule` | string ou null | nome da regra/assinatura quando aplicável |
| `tags` | array de string | limitado a 32 itens, 64 chars cada |
| `evidence` | array | máximo 16 itens por finding; cada `value` ≤ `LIM-006` bytes; `truncated` indica corte |

`source.rule_namespace` é opcional. Todo item de evidência originado da amostra
é **dado não confiável**: nunca é interpretado, renderizado como HTML ou
copiado para um shell.

Deduplicação: se dois achados geram a mesma `finding_key`, mantém-se o de maior
severidade; empate preserva o primeiro em ordem determinística e incrementa
`confidence` apenas se ambos vierem de fontes distintas (caso contrário,
descarta-se o duplicado). O motor nunca emite `finding_key` vazia.

`evidence[].offset` é o offset em bytes no arquivo quando conhecido; `null`
quando não se aplica. Evidência de strings longas é truncada para
`LIM-006` bytes com `truncated: true`.

### 4.2 Indicadores

Indicadores extraídos (URLs, domínios, IPs, caminhos) não são findings por si
só. Vão em `indicators[]`:

```json
{ "kind": "url", "value": "http://example.invalid/a", "offset": 1024, "source": "strings" }
```

`kind` ∈ `url`, `domain`, `ipv4`, `ipv6`, `email`, `windows_path`, `unix_path`.
Máximo `LIM-007` indicadores por análise; excedente marca
`coverage.limitations` com `INDICATORS_TRUNCATED`. Valores são truncados em
`LIM-006` bytes. Extração inicial na Fase 1: URLs `http(s)://`, IPv4 e caminhos
Windows/Unix por regex limitada sobre strings extraídas. Sem resolução DNS,
sem rede.

### 4.3 Execução de checagem

Cada analisador e motor selecionado gera um registro em `coverage.checks`:

```json
{
  "kind": "engine",
  "name": "yara-x",
  "status": "ok",
  "version": "1.25.0",
  "detail": null,
  "duration_ms": 12,
  "ruleset_digest": "sha256:ab12...",
  "rule_count": 3,
  "findings_count": 1
}
```

`kind` ∈ `analyzer`, `engine`. `status` ∈ `ok`, `skipped`, `error`,
`timeout`, `unavailable`. Regra de cobertura:

- `coverage.complete` é `true` somente se todo analisador/motor **selecionado e
  aplicável** terminou com `status: ok` e nenhum limite de leitura/truncamento
  que reduza o escopo foi atingido.
- Motor em `auto` que não está disponível é registrado como `unavailable`, não
  conta como selecionado e **não** torna a cobertura incompleta. Motor pedido
  explicitamente (lista nomeada em `--engines`/config) e indisponível torna a
  cobertura incompleta.
- `skipped` por ausência de regras, formato não aplicável ou opção desligada
  registra motivo em `detail`; só torna a cobertura incompleta quando a
  checagem foi selecionada explicitamente.
- Truncamentos de strings, indicadores ou findings são registrados em
  `coverage.limitations` com código estável (ex.: `STRINGS_TRUNCATED`) e tornam
  `coverage.complete = false`.

Códigos de limitação iniciais (lista fechada para a v0.1; novos códigos exigem
atualização desta spec): `ANALYSIS_BYTES_TRUNCATED`, `STRINGS_TRUNCATED`,
`INDICATORS_TRUNCATED`, `FINDINGS_TRUNCATED`, `ENGINE_TIMEOUT`, `ENGINE_ERROR`,
`ENGINE_UNAVAILABLE`, `ARCHIVE_LIMIT`, `FORMAT_MALFORMED`, `RULES_EMPTY`,
`RULES_COMPILE_ERROR`.

## 5. Mapeamento de fontes para findings

### 5.1 YARA-X (Fase 1)

- Cada regra que casar gera um finding com `finding_key = "yara:<rule>"`,
  onde `<rule>` é o identificador da regra YARA. Todas as regras são
  compiladas no namespace `default` (spec 004 §3.2).
- `severity`: meta `nethr_severity` com valor em `info|low|medium|high|critical`
  (case-insensitive). Ausente ou inválido → `medium`, e a regra usa
  `confidence: high` por padrão. Severidade inválida não invalida o match.
- `confidence`: `high` (match de assinatura exata). Meta opcional
  `nethr_confidence` em `low|medium|high` pode reduzir; nunca aumenta para além
  de `high`.
- `title`: `"YARA rule matched: <rule>"`.
- `description`: meta `description` da regra, se presente, truncada e tratada
  como dado; senão frase padrão determinística.
- `tags`: tags da regra (limitadas).
- Evidência: padrões casados fornecidos pelo YARA-X (limite por finding),
  com offset quando disponível. Nunca incluir a regra inteira nem conteúdo
  fora do match.

### 5.2 ClamAV (Fase 2)

- Resposta `FOUND` gera um finding `category: signature`, `severity: critical`,
  `confidence: high`, `source.type: clamav`, `source.rule` = nome da assinatura
  retornada, `finding_key = "clamav:<assinatura>"`.
- Resposta `OK` não gera finding. Erro, timeout ou ausência do motor gera
  `coverage.checks` com status correspondente; nunca gera veredicto `clean`.

### 5.3 Analisadores estáticos (Fase 1)

PE e ELF produzem metadados estruturados (seções, imports etc.) além de
findings apenas para anomalias definidas. Heurísticas iniciais:

| Código | Condição | Severidade | Confiança |
|---|---|---|---|
| `pe.high_entropy_section` | seção com tamanho bruto ≥ 4096 bytes e entropia de Shannon ≥ 7.2 bits/byte | `medium` | `medium` |
| `elf.high_entropy_section` | mesma condição, seção com flag `SHF_ALLOC` | `medium` | `medium` |
| `pe.signature_present` | certificado Authenticode presente (metadado informativo, não atestação) | `info` | `high` |
| `format.malformed_<formato>` | cabeçalho reconhecido mas incoerente/truncado | `low` | `high` |

Nenhuma heurística isolada eleva o veredicto a `malicious`. Ajustes de
limiar exigem teste com corpus benigno e malicioso documentado em `TESTING.md`.

### 5.4 Heurísticas de script (Fase 2)

Conservadoras e por padrão `medium`/`low`, nunca `critical`. Regras iniciais:
`script.powershell.encoded_command` (parâmetro `-EncodedCommand`/`-enc` com
blob base64), `script.powershell.download_cradle` (`IEX` + `DownloadString`/
`Invoke-WebRequest`/`WebClient`), `script.shell.curl_pipe` (download seguido de
execução via pipe), `script.javascript.eval_decode` (`eval` + `atob`/`unescape`
em texto curto), `script.generic.base64_blob` (blob base64 longo em script).
Cada uma com evidência truncada e teste positivo/negativo. O threshold de
comprimento do blob é constante documentada e testada.

### 5.5 Listas de hashes offline (Fase 2)

Formato de arquivo de texto: um SHA-256 hex (64 caracteres) por linha, linhas
vazias e `#` ignoradas. Match → finding `category: signature`, `severity:
critical`, `confidence: high`, `source.type: hashlist`. Listas são carregadas
de caminhos configurados; nenhuma descarga automática.

## 6. Política de veredicto

Versão da política: `POLICY_VERSION = "1"` (registrada no relatório). A
avaliação é determinística e usa apenas findings consolidados + cobertura +
existência de checagens de detecção concluídas.

Definição de **checagem com poder de detecção**: motor de assinatura com
`status: ok` que efetivamente examinou o arquivo (YARA-X com ≥ 1 regra, ClamAV,
lista de hashes) ou analisador específico de formato concluído (`pe`, `elf`,
`zip`, `pdf`, `ole`, `script`). `strings` e hash isoladamente **não** contam.

Precedência:

1. Existe finding com `severity: critical` → **`malicious`**.
2. Existe finding com `severity: high` ou `medium` → **`suspicious`**.
3. `coverage.complete == false` → **`inconclusive`**.
4. Existe ao menos uma checagem com poder de detecção concluída → **`clean`**.
5. Caso contrário → **`unknown`**.

Consequências:

- Um finding `malicious`/`suspicious` prevalece mesmo com cobertura incompleta;
  a limitação continua visível em `coverage`.
- `clean` exige cobertura completa **e** ao menos uma checagem de detecção.
- YARA-X habilitado em `auto` sem regras registra `RULES_EMPTY` (limitação) e
  não conta como checagem de detecção. Se nada mais detectável rodou, o
  resultado é `unknown`; se outro analisador de formato rodou e a cobertura
  ficou incompleta, o resultado é `inconclusive`.
- Erro de compilação de uma regra é limitação (`RULES_COMPILE_ERROR`), não
  desliga o motor para as regras válidas restantes.
- Nenhum score numérico é calculado na v0.1.

Estrutura:

```json
"verdict": {
  "value": "suspicious",
  "policy_version": "1",
  "statement": "Absence of detection is not proof of safety.",
  "reasons": [
    { "finding_key": "pe:high_entropy_section", "effect": "suspicious" }
  ]
}
```

`reasons` lista no máximo os findings que determinaram o veredicto (severidade
média+), em ordem determinística. Para `inconclusive`, `reasons` é vazio e
`coverage.limitations` explica o motivo; para `unknown`, o mesmo, com
`coverage` mostrando o que rodou.

## 7. Lote

- Cada arquivo gera uma análise independente com seu próprio `analysis_id`.
- O veredicto agregado é o de maior precedência entre as análises
  (`malicious` > `suspicious` > `inconclusive` > `unknown` > `clean`).
- `summary.coverage_complete` é `true` somente se todas as análises tiverem
  cobertura completa.
- Erro de E/S em um arquivo é registrado como item de erro no lote
  (`analyses[].error`) e os demais continuam; se nenhum arquivo pôde ser
  analisado, o comando sai com `E_IO`/`E_NOT_FOUND`.
- O lote respeita `LIM-003` (máximo de arquivos). Excedente é recusado antes da
  análise, com `E_POLICY_MAX_FILES` e lista do limite; não há truncamento
  silencioso de diretório.

## 8. Reproducibilidade

Cada análise registra:

- `tool.version` e `schema_version`;
- `verdict.policy_version`;
- para cada motor: `version`, `ruleset_digest` (SHA-256 sobre a representação
  canônica do conjunto carregado: caminho relativo ordenado + conteúdo) e
  `rule_count`;
- `sample.hashes.sha256` e tamanho;
- os limites efetivos que afetaram a execução (`coverage.limitations`).

Reexecutar a mesma análise com o mesmo binário, regras e configuração deve
produzir o mesmo conjunto de findings (ignorando `analysis_id`, `created_at` e
`duration_ms`). Um teste de integração compara dois relatórios normalizados.
