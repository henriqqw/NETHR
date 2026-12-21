# NETHR — Segurança

Este documento resume o threat model e as práticas de segurança do NETHR. A
especificação normativa está em
[specs/007-security-and-limits.md](specs/007-security-and-limits.md); em caso
de divergência, a spec prevalece e este arquivo é atualizado.

## 1. Garantias de desenho

- **Nunca executa a amostra.** Análise é leitura de bytes; não há shell,
  emulador ou VM na v0.1.
- **Sem rede por padrão.** `scan`, `hash`, `history`, `report`,
  `engines status` e MCP não abrem sockets nem consultam DNS. A única operação
  de rede é `rules update --from https://...` (Fase 2), explícita, com HTTPS e
  SHA-256 obrigatórios.
- **Sem upload.** Nenhuma amostra, hash ou relatório sai da máquina, exceto se
  o operador configurar um `clamd` remoto (a amostra é então enviada ao
  endpoint escolhido; documentado em `engines status`/README).
- **Limites ativos por padrão.** Tamanho de arquivo, bytes analisados, lote,
  findings, strings, indicadores, timeout, archive e regras
  (`LIM-001`..`LIM-012`). Excesso é recusado ou reportado como limitação;
  nunca silencioso.
- **Entrada hostil é dado.** Nomes, strings, metadados, descrições de regras
  e respostas de motor são tratados como dados; nunca instruções, HTML ativo
  ou comandos. Saídas textuais sanitizam caracteres de controle; JSON escapa
  por serialização; HTML usa escaping e CSP sem scripts.
- **Caminhos confinados.** O MCP exige `--allow-root`; path traversal, ADS,
  device paths e symlinks que escapam são recusados. Recursão não segue
  symlinks.
- **Memória segura.** `#![forbid(unsafe_code)]`; parsers em Rust (goblin,
  YARA-X, zip) com limites e testes de entrada malformada.
- **Supply chain.** `Cargo.lock` commitado, builds `--locked`, auditoria de
  dependências no CI. LIEF foi adiado porque baixa artefatos nativos em tempo
  de build; ClamAV é externo por licença (GPL-2.0) e isolamento.

## 2. Modelo de ameaças (resumo)

| Ativo | Ameaça | Controle principal |
|---|---|---|
| Host do analista | execução acidental de amostra | nenhum caminho de execução; ClamAV por stdin/stream |
| Host do analista | exploit de parser/DoS | Rust seguro, limites, streaming, timeout |
| Host do analista | archive bomb / path traversal | sem extração na v0.1; guardas de tamanho/ratio/nomes |
| Dados e terminal | injeção de terminal/HTML/Markdown/SQL | sanitização, escaping, CSP, queries parametrizadas |
| Agente de IA | prompt injection via amostra | conteúdo como dado, ferramentas sem execução, `_meta` não confiável, `AGENTS.md` |
| Cadeia de suprimentos | dependência vulnerável/maliciosa | lockfile, auditoria, mínimo de dependências, revisão de build scripts |
| Privacidade | envio implícito de dados | zero rede por padrão; sem telemetria; única exceção explícita acima |

Fora de escopo: host/kernel comprometidos, adulteração do binário do NETHR,
segurança do transporte/endpoint de um ClamAV remoto, malware que explora
vulnerabilidade de hardware durante a leitura.

## 3. Versões suportadas

Não há release publicada. Quando houver, a política de suporte será
documentada aqui e no `README.md`; correções de segurança serão aplicadas na
versão mais recente e anunciadas no `CHANGELOG.md`.

## 4. Como relatar uma vulnerabilidade

O repositório ainda não foi publicado. Antes da Fase 1, um canal privado
(security advisory do repositório ou contato definido pelo mantenedor) será
registrado nesta seção. Até lá:

- não abra issue pública com detalhes exploráveis;
- descreva o impacto, a versão/commit, o ambiente e um passo a passo mínimo
  de reprodução;
- não inclua amostras reais de malware nem dados de terceiros.

## 5. Uso esperado

O NETHR é uma ferramenta de triagem local. Ele não substitui antivírus, EDR,
sandbox ou julgamento humano. `clean` significa apenas que as checagens
executadas não encontraram nada; o relatório sempre declara cobertura,
limitações e a frase "Absence of detection is not proof of safety.".
