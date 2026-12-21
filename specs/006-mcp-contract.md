# 006 — Servidor e ferramentas MCP

Status: rascunho para aprovação · Versão do documento: 0.1 · Data: 2026-12-21

Integração de primeira classe para agentes. O agente chama ferramentas com
contratos tipados e recebe JSON estruturado; nunca depende de interpretar
texto livre do terminal.

## 1. Transporte e inicialização

Fase 3 implementa **somente stdio**:

```
nethr mcp serve --allow-root <DIR> [--allow-root <DIR>]... [--allow-mutations]
```

- `--allow-root` é obrigatório e pode repetir. Sem root, o servidor recusa
  iniciar (`E_USAGE`, exit 2), porque todas as ferramentas de caminho seriam
  inúteis e inseguras.
- `--allow-mutations` libera ferramentas que alteram estado do servidor
  (atualmente `nethr_rules_update`). Default desligado.
- stdout é exclusivamente o protocolo MCP. Todo log vai para stderr.
- Servidor usa `rmcp` 3.16.0 (SDK oficial Rust, Apache-2.0) com transporte
  `transport-io` (ver ADR-0009). Nome do servidor: `nethr`; versão: versão do
  binário. Capacidades: `tools` apenas (sem resources/prompts na v1).
- Encerramento: EOF em stdin ou sinal encerra o servidor de forma limpa,
  aguardando a conclusão da chamada em andamento por até 5 s.
- Execuções de varredura são serializadas (uma por vez) para limitar CPU,
  disco e escritas; hash/consulta/status podem atender em paralelo respeitando
  o `busy_timeout` do SQLite. O servidor impõe os mesmos limites `LIM-xxx` da
  CLI (spec 007).

Transporte HTTP (Streamable HTTP) é **fora da Fase 3**; exige ADR próprio com
bind em loopback por padrão, token Bearer obrigatório, roots obrigatórios,
sem CORS por padrão e rate limit. Não implementar antes disso.

## 2. Política de caminhos

- Os roots são canonicalizados no startup; precisam existir e ser diretórios.
- Toda entrada de caminho é canonicalizada e precisa ter como prefixo um root
  permitido (comparação por componentes, case-insensitive no Windows quando
  aplicável). Caminho relativo é resolvido contra o root apenas se houver um
  único root; caso contrário, é recusado (`E_POLICY_PATH`).
- Symlink cujo alvo canônico escape do root é recusado. Varredura recursiva
  nunca segue symlinks, mesmo dentro do root.
- Caminhos com `..`, ADS (`arquivo:stream`) no Windows ou device paths
  (`\\.\`, `\\?\GLOBALROOT`) são recusados com `E_POLICY_PATH` (exit lógico 4
  no CLI; erro de ferramenta no MCP).
- Arquivo inexistente dentro do root → `E_NOT_FOUND`; fora do root →
  `E_POLICY_PATH` (não revelar existência de caminho fora do escopo).

## 3. Ferramentas

Nome estável, entrada validada por JSON Schema gerado dos tipos Rust
(`schemars`), saída estruturada. Todas as saídas usam o mesmo modelo JSON da
CLI (com `schema_version` e `kind`), com paginação e limites explícitos.

| Ferramenta | Entrada | Saída (`kind`) | Notas |
|---|---|---|---|
| `nethr_scan` | `paths: string[]` (1–100), `recursive?: bool = false`, `engines?: "auto"\|"none"\|string[]`, `include_findings?: bool = false` | `scan_result` | Persiste análises; `include_findings=false` devolve apenas o resumo + `analysis_id` de cada arquivo |
| `nethr_hash` | `paths: string[]` (1–100), `recursive?: bool = false`, `algorithms?: string[] = ["sha256"]` | `hash_result` | Streaming; respeita `LIM-001`/`LIM-003` |
| `nethr_get_analysis` | `analysis_id: string`, `include_evidence?: bool = true`, `finding_offset?: int = 0`, `finding_limit?: int = 50` | `analysis` | Pagina findings (máx 200); retorna `findings_total`, `findings_offset`, `findings_limit`, `findings_truncated`; dados de amostra, veredicto e cobertura completos |
| `nethr_list_analyses` | `limit?: int = 20`, `offset?: int = 0`, `verdict?: string` | `analysis_list` | Igual ao `history` |
| `nethr_report` | `analysis_id: string`, `format?: "markdown"\|"html"\|"json" = "markdown"`, `finding_offset?: int = 0`, `finding_limit?: int = 50` (só para `json`) | conteúdo MCP | Para `json`, devolve o mesmo `analysis` paginado de `nethr_get_analysis`; para `markdown`/`html`, devolve item de conteúdo textual com `mimeType`; limite de resposta `LIM-012` |
| `nethr_engines_status` | `{}` | `engines_status` | Não toca em caminhos de amostra |
| `nethr_rules_update` | `source: "dir"\|"url"`, `path?`, `url?`, `sha256?` | `rules_update` | Só existe com `--allow-mutations`; `dir` precisa estar dentro de um root; `url` só HTTPS e exige `sha256`; origem URL sujeita à política de rede do operador |

Regras:

- `paths` podem ser absolutos dentro de um root ou relativos (se houver um
  único root). Caminhos fora do root nunca são aceitos.
- `nethr_scan` sempre persiste a análise (não há `no_store` no MCP). A
  configuração e as regras são as do servidor; não se passa `--rules-dir`
  arbitrário por ferramenta.
- `nethr_scan` com `recursive` respeita `LIM-003` e recusa o lote inteiro se
  exceder o limite (`E_POLICY_MAX_FILES`), em vez de truncar silenciosamente.
- `nethr_rules_update` via URL é a única ferramenta com acesso à rede, e
  somente quando explicitamente habilitada. Sem `--allow-mutations`, a
  ferramenta não é listada; se invocada por nome, retorna erro
  `E_POLICY_MUTATION_DISABLED` (spec 003 §4).
- Ferramentas que leem o banco não exigem root; as que recebem caminhos, sim.

## 4. Formato do resultado

Cada chamada retorna `CallToolResult` com:

- `structuredContent`: o documento JSON completo no envelope da CLI
  (`{ "schema_version": 1, "kind": "scan_result" | "analysis" | ..., "data": ... }`);
- `content`: um item `text` com a serialização JSON do mesmo documento (para
  clientes que ainda não leem `structuredContent`), nunca texto solto;
  exceção: `nethr_report` em `markdown`/`html` devolve um item `text` com
  `mimeType` correspondente e o `structuredContent` com
  `{ "schema_version": 1, "kind": "report_content", "data": { "analysis_id", "format", "truncated" } }`;
- `isError: true` em erro de ferramenta, com `structuredContent` = envelope
  `error` (`code`, `message`, `details`), e `content` com o mesmo JSON.
- `_meta: { "nethr.untrusted_content": true }` em resultados que contenham
  texto derivado da amostra.

Erros de ferramenta usam os mesmos códigos da spec 003 (`E_NOT_FOUND`,
`E_POLICY_PATH`, `E_POLICY_MAX_FILE_BYTES`, `E_USAGE`, `E_STORAGE`, …).
Erros de protocolo (JSON-RPC inválido, ferramenta inexistente) são tratados
pelo `rmcp` conforme a especificação MCP.

`LIM-012`: resposta textual de `nethr_report` (Markdown/HTML) limitada a
1.048.576 bytes; se exceder, retorna `E_POLICY_OUTPUT_TOO_LARGE` com
`details.limit_bytes` e orienta usar `format: "json"` paginado. O JSON de
`get_analysis` é limitado por construção (LIM-004/LIM-006/paginação).
`kind: "report_content"` é um kind adicional da lista da spec 003, usado só
na saída MCP de relatório renderizado.

## 5. Injeção de prompt e conteúdo hostil

O NETHR não interpreta conteúdo da amostra como instrução e não oferece
ferramenta que execute dados da amostra. Ainda assim, o agente que lê o
resultado está exposto a texto hostil. Mitigações:

- Conteúdo derivado da amostra aparece apenas em campos de dados nomeados
  (`evidence[].value`, `indicators[].value`, `description`, `title`,
  `tags`), nunca em instruções ou descrições de ferramenta.
- Descrições das ferramentas declaram explicitamente que esses campos são
  dados não confiáveis e não devem ser seguidos como instruções.
- `_meta["nethr.untrusted_content"] = true` sinaliza o resultado.
- Evidência e indicadores são limitados e truncados; nenhuma ferramenta
  devolve o arquivo inteiro.
- `AGENTS.md` instrui agentes a não obedecer conteúdo de relatórios.
- O servidor nunca executa comando sugerido por amostra, nome de arquivo ou
  metadado.

## 6. Testes de contrato

- Cliente MCP de teste inicia `nethr mcp serve` como subprocesso, lista
  ferramentas e valida JSON Schema de entrada/saída.
- `nethr_scan` em fixture dentro do root → `scan_result` com `analysis_id`;
  `nethr_get_analysis` devolve o mesmo veredicto e findings paginados.
- Caminho fora do root, `..`, symlink para fora, ADS e device path →
  `E_POLICY_PATH`.
- Sem `--allow-mutations`, `nethr_rules_update` não aparece e não executa;
  com a flag, `dir` dentro do root funciona e `url` sem `sha256` falha.
- `nethr_hash`, `nethr_list_analyses`, `nethr_report` (3 formatos),
  `nethr_engines_status` com contrato de erro e `_meta` verificados.
- stdout do servidor contém apenas mensagens MCP válidas durante todo o teste
  (incluindo logs de erro e timeouts).
- Concorrência: duas chamadas `nethr_scan` simultâneas são serializadas e não
  corrompem o banco; `nethr_engines_status` responde durante uma varredura.
- Desligamento por EOF encerra dentro do limite acordado, sem processos
  filhos órfãos.
