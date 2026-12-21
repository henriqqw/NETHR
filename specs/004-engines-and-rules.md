# 004 — Motores de assinatura, status e regras

Status: rascunho para aprovação · Versão do documento: 0.1 · Data: 2026-12-21

Motores de assinatura respondem "o arquivo casa com conhecimento de má
reputação?". Eles são externos ao núcleo de análise: o orquestrador conhece
apenas um contrato de execução (seleção, saúde, varredura, resultado). Nenhum
motor executa a amostra.

## 1. Contrato conceitual

Cada motor implementa operações equivalentes a:

1. `probe()` → estado atual (`ready`, `degraded`, `unavailable`, `error`),
   versão, detalhe, digest/contagem do ruleset quando aplicável.
2. `scan(sample_handle, options)` → lista de findings brutos + metadados de
   execução, respeitando timeout e limites.
3. `describe()` → nome estável, versão, origem do ruleset (sem segredos).

O orquestrador:

- decide a seleção (`auto`, `none`, lista explícita);
- chama `probe()` para o status e `scan()` por arquivo;
- converte resultados brutos em `Finding` (spec 002);
- registra uma entrada em `coverage.checks` por motor selecionado;
- nunca deixa exceção de motor derrubar a análise. Pânico de biblioteca não
  deve escapar; `catch_unwind` é permitido apenas na fronteira de motor
  externo, com teste que o exercita.

Motor com falha ou timeout gera limitação `ENGINE_ERROR`/`ENGINE_TIMEOUT` e
status correspondente em `coverage.checks`.

## 2. Seleção de motores

| Modo | Comportamento |
|---|---|
| `auto` (default) | usa cada motor habilitado/candidato que esteja disponível; motores indisponíveis aparecem como `unavailable` e **não** tornam a cobertura incompleta |
| `none` | nenhum motor de assinatura; apenas analisadores estáticos |
| lista explícita | somente os motores nomeados; se um deles estiver indisponível, registra `unavailable` e a cobertura fica incompleta |

Motores previstos e seus nomes estáveis: `yara` (motor `yara-x`), `clamav`,
`hashlist`. `--engines` aceita os nomes `yara`, `clamav`, `hashlist`.
Nome desconhecido → `E_ENGINE_UNKNOWN` (exit 2).

Um motor com `enabled = false` na configuração não é selecionado em `auto` e
não aparece como falha; se pedido explicitamente, é erro de uso
(`E_USAGE`, "engine disabled by configuration").

## 3. YARA-X (Fase 1)

### 3.1 Stack

- Crate oficial `yara-x` 1.25.0 (BSD-3-Clause, MSRV 1.95), features default.
  Ver ADR-0003 e `TECH_STACK.md` para implicações de supply chain (wasmtime
  transitivo) e decisão de versão.
- Compilação de regras em processo; varredura em memória/arquivo conforme a
  API oficial. Timeout de varredura usa `Scanner::set_timeout` (API verificada
  no crate 1.25.0); ao expirar, o motor retorna `timeout`.

### 3.2 Carregamento de regras

Ordem de resolução do conjunto efetivo:

1. `--rules-dir` (pode repetir) → usa exatamente esses diretórios.
2. senão, `engines.yara.rules_dirs` não vazio → usa esses diretórios.
3. senão, conjunto ativo instalado por `rules update` em `<home>/rules`.
4. senão, nenhum diretório: motor fica `degraded` com `RULES_EMPTY`.

Dentro de cada diretório, apenas `*.yar` e `*.yara` regulares, sem recursão
e sem seguir symlinks. Todos os arquivos são compilados no namespace
`default`. Regras com `include` usam os diretórios de regras como include
paths (restritos ao conjunto).

Erros de compilação:

- Na varredura (carregamento de rotina): arquivo problemático é excluído com
  detalhe em `coverage` (`RULES_COMPILE_ERROR`), as regras válidas restantes
  continuam. Se nenhuma regra compilar, motor fica `error`/`unavailable` e a
  cobertura fica incompleta quando pedido explicitamente.
- Em `rules update`: qualquer erro de compilação rejeita o conjunto inteiro
  (`E_RULES_INVALID`), sem alterar o ativo.

Limites: `LIM-010` (arquivos, regras, bytes totais). Exceder → erro de política
na atualização; na varredura, limitação + regras carregadas até o limite.

### 3.3 Mapeamento de match

Conforme spec 002 §5.1. Metadados reconhecidos: `nethr_severity`,
`nethr_confidence`, `description`, `tags` (campo YARA `tags`, não meta).
`finding_key = "yara:<rule>"`. O namespace é sempre `default` na v0.1.

### 3.4 Ruleset e digest

- Conjunto de regras em uso é identificado por
  `ruleset_digest = "sha256:<hex>"`: SHA-256 sobre, para cada arquivo em ordem
  lexicográfica de caminho relativo (UTF-8, separador `/`), `path + "\0" +
  bytes + "\0"`. O digest não inclui mtime nem caminho absoluto.
- `rule_count` é o número de regras compiladas com sucesso.
- O digest é registrado em `coverage.checks` e em `engines status`.

## 4. ClamAV (Fase 2)

### 4.1 Integração

ClamAV é GPL-2.0. O NETHR **não** faz link com `libclamav`; usa os
executáveis/protocolos oficiais como processo externo. Ver ADR-0004.

Modos (`engines.clamav.mode`):

| Modo | Mecanismo |
|---|---|
| `clamd` | TCP/unix socket, protocolo INSTREAM |
| `clamscan` | subprocesso `clamscan`, amostra enviada por stdin |
| `auto` (default) | tenta `clamd` configurado; se indisponível, tenta `clamscan` no PATH/configurado |

Configuração: `enabled` (default `true` em Fase 2, mas só selecionado em
`auto` se disponível), `mode`, `clamd_endpoint` (`tcp://host:port` ou
`unix:///caminho`), `clamscan_path`, `timeout_seconds` (default 120).

Validação do endpoint: host/porta válidos; unix socket apenas em plataformas
Unix. Sem TLS implícito; se o endpoint remoto for usado, a segurança do
transporte é responsabilidade do operador (documentado em SECURITY.md).

### 4.2 Protocolo clamd

- `PING`: envia `zPING\0`, espera `PONG` em até 5 s (probe).
- `VERSION`: envia `zVERSION\0`, lê uma linha (`ClamAV <versão>`), limite
  4 KiB.
- `INSTREAM`: envia `zINSTREAM\0`, depois chunks de `4 bytes big-endian
  length + dados` (64 KiB por chunk) até o arquivo terminar, seguido de
  length zero; lê uma linha de resposta (limite 4 KiB).
- Respostas: `stream: OK` → limpo; `stream: <assinatura> FOUND` → finding;
  qualquer outra coisa (incluindo `... ERROR`, `UNKNOWN COMMAND`, EOF) →
  erro de motor.
- Timeouts separados de conexão (5 s) e de operação (`timeout_seconds`) em
  todas as leituras/escritas. Nenhum timeout deixa thread bloqueada
  indefinidamente; o motor retorna `timeout`.
- O arquivo é relido em streaming do handle da amostra, nunca montado
  inteiro em memória.

### 4.3 Protocolo clamscan

- Descoberta de versão: executa `[clamscan, "--version"]` com timeout curto,
  sem shell.
- Varredura: `[clamscan, "--no-summary", "-"]` com a amostra em stdin,
  stdout/stderr drenados com limite (64 KiB cada) e timeout com kill do
  processo filho.
- Exit codes do ClamAV: `0` limpo, `1` encontrado (linha
  `<assinatura> FOUND`), `2` erro. Outro código ou parse inválido →
  `ENGINE_ERROR`.
- O caminho da amostra nunca é passado como argumento para evitar injeção de
  opção e problemas com nomes iniciados por `-`.

### 4.4 Mapeamento

Match `FOUND` → finding `critical`/`high` com `source.type: clamav`. `OK` não
gera finding. Versão do ClamAV no `coverage.checks`. Detecção `FOUND` domina o
veredicto (`malicious`).

## 5. Listas de hashes offline (Fase 2)

- Configuração: `engines.hashlist.enabled` (default `false`) e
  `engines.hashlist.paths = ["..."]`.
- Formato: UTF-8, um SHA-256 hex (64 chars, case-insensitive) por linha;
  linhas vazias e iniciadas por `#` ignoradas; linhas inválidas são erro de
  configuração (`E_CONFIG`) com número da linha.
- Carregamento em memória (HashSet); digest do conjunto = SHA-256 dos hashes
  ordenados; `rule_count` = quantidade de hashes; `ruleset_digest` no relatório.
- O hash SHA-256 da amostra é consultado antes de rodar o motor; match gera
  finding `critical`/`high`, `source.type: hashlist`, `finding_key =
  "hashlist:sha256:<hash>"`.
- Nenhuma atualização remota automática. Download não faz parte do motor.

## 6. Atualização controlada de regras (Fase 2)

`nethr rules update` implementa:

1. **Origem.** `--from DIR` (arquivos locais) ou `--from https://...` com
   `--sha256` obrigatório. HTTP sem TLS é recusado.
2. **Aquisição.** Download limitado a `LIM-010` (bytes), timeout, User-Agent
   `nethr/<versão>`. ZIP é lido em memória com as mesmas guardas de arquivo
   (sem extração para disco; caminhos relativos, sem `..`, sem absolutos, sem
   symlinks, máximo de entradas e bytes descomprimidos). Qualquer violação →
   `E_RULES_INVALID`/`E_POLICY_*` e nada é instalado.
3. **Compilação.** Todos os arquivos são compilados por YARA-X no conjunto
   candidato. Qualquer erro → `E_RULES_INVALID`; conjunto ativo intacto.
4. **Digest.** Calculado conforme §3.4 antes da instalação.
5. **Instalação atômica.** Cria `<home>/rules/sets/<digest>/` com os arquivos,
   grava `manifest.json` (digest, contagem, origem, data UTC, versão do
   NETHR), e por último grava `active.json` atomicamente (arquivo temporário
   no mesmo diretório + rename). Um crash antes do rename deixa o ponteiro
   antigo. Conjuntos antigos: mantém os 3 mais recentes; os demais podem ser
   removidos em execuções futuras de update (nunca durante uma varredura).
6. **Verificação.** Após escrever, o NETHR recarrega o conjunto do disco e
   compara digest/contagem; divergência → `E_STORAGE`/`E_INTERNAL`, ponteiro
   antigo restaurado se ainda existir.

`manifest.json` mínimo:

```json
{
  "digest": "sha256:...",
  "rule_count": 3,
  "files": [{ "path": "rules.yar", "sha256": "..." }],
  "source": "dir:/path" ,
  "installed_at": "2026-12-21T17:00:00Z",
  "nethr_version": "0.1.0"
}
```

Sem atualização automática em background. `rules update` é o único comando de
rede da v0.1/Fase 2, e só acessa a origem explicitamente informada.

## 7. Status (`engines status`)

| Motor | Campo | Regras |
|---|---|---|
| `yara-x` | `status`, `version`, `rule_count`, `ruleset_digest`, `detail` | `ready` com regras; `degraded` sem regras (`RULES_EMPTY`) ou com arquivos inválidos parciais; `error` se o conjunto ativo é inválido/ilegível |
| `clamav` | `status`, `version`, `detail` | `ready` se probe responde; `unavailable` se binário/endpoint ausente; `error` se responde com erro/timeout |
| `hashlist` | `status`, `detail`, `rule_count`, `ruleset_digest` | `unavailable` se desabilitado/sem caminhos; `ready` com listas carregadas |

`engines status` nunca falha por motor ausente; retorna 0. Detalhe de erro de
configuração de motor é `error`. `probe()` não envia amostra, não escreve e
tem timeout curto (≤ 5 s por motor).

## 8. Testes de contrato

- YARA-X: regra EICAR compila e casa; regra inválida isolada não impede as
  válidas; timeout configurado e exercitado com regra patológica controlada;
  digest estável entre execuções; `finding_key` determinística.
- ClamAV: servidor fake local valida INSTREAM byte a byte (limites, chunks,
  terminator); respostas OK/FOUND/ERROR/EOF; timeout; versão. Teste de
  integração real com `clamd`/`clamscan` via Docker é opcional, marcado com
  variável de ambiente, e nunca roda por padrão.
- Hashlist: parsing, linhas inválidas, duplicatas, match e não-match.
- Rules update: diretório local, ZIP com path traversal, checksum divergente,
  regra inválida, falha simulada antes/depois do rename, retenção de 3
  conjuntos.
