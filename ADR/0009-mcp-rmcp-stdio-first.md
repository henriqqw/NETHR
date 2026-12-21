# ADR-0009 — MCP via rmcp, stdio primeiro, roots obrigatórios

Status: proposto · Data: 2026-12-21

## Contexto

Integração MCP é requisito de primeira classe, mas um servidor HTTP local é
uma superfície de ataque e um processo a mais para operar. A maioria dos
clientes MCP inicia o servidor como subprocesso e fala por stdio. Existe SDK
oficial em Rust (`rmcp`, 3.16.0, Apache-2.0, mantido pelo projeto MCP).

## Decisão

- Usar `rmcp` 3.16.0 com transporte stdio (`transport-io`, `server`) na
  Fase 3. Nome do servidor `nethr`; apenas capability `tools`.
- Ferramentas tipadas com entrada/saída em JSON estruturado (mesmos modelos
  da CLI); retornar `structuredContent` e também um item de texto JSON.
- `--allow-root` obrigatório e repetível; toda leitura de caminho é
  canonicalizada e confinada a um root. `..`, ADS, device paths e symlink que
  escapa são recusados com `E_POLICY_PATH`.
- Mutações desligadas por padrão (`--allow-mutations`). A única ferramenta
  mutante inicial é `nethr_rules_update`; URL só HTTPS com SHA-256.
- Saídas limitadas por paginação de findings e `LIM-012`; `_meta` marca
  conteúdo derivado da amostra como não confiável; descrições alertam contra
  prompt injection.
- Varredura serializada; consultas podem ser concorrentes. stdout é o
  protocolo, logs em stderr.
- HTTP/Streamable HTTP fica fora da Fase 3; exige ADR com bind loopback,
  token Bearer obrigatório, roots obrigatórios, sem CORS default e rate limit.
- Concorrência com o CLI: o MCP escreve no mesmo SQLite; `busy_timeout` e
  serialização de escritas evitam corrupção.

## Consequências

- Instalação trivial no cliente MCP (comando filho), sem porta nem token.
- Sem acesso remoto por padrão; quem quiser HTTP espera um ADR e uma fase.
- O servidor precisa tratar encerramento limpo e não vazar processos filhos.
- A segurança de caminhos é responsabilidade do servidor, não do cliente.

## Alternativas consideradas

- **JSON-RPC próprio:** manutenção de protocolo e schema; rejeitado.
- **Wrapper externo (Python/Node):** contraria o requisito de ferramenta
  independente em Rust e cria duas stacks; rejeitado.
- **HTTP primeiro:** mais superfície e sem ganho para o caso de uso local;
  rejeitado.
- **stdio sem `--allow-root`:** permitiria ao agente ler qualquer arquivo do
  host; rejeitado.

## Referências

- https://modelcontextprotocol.io/
- https://github.com/modelcontextprotocol/rust-sdk
- `specs/006-mcp-contract.md`
- ThreatFlux file-scanner (MCP stdio com `--allow-root` e token HTTP)
