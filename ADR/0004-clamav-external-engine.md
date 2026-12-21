# ADR-0004 — ClamAV como motor externo via clamd/clamscan

Status: proposto · Data: 2026-12-21

## Contexto

O NETHR deve integrar o ClamAV como motor antivírus. O ClamAV é GPL-2.0;
linkar `libclamav` contaminaria a licença do binário e exigiria toolchain C
e bibliotecas de sistema. Além disso, o motor precisa falhar de forma
graciosa quando o ClamAV não está instalado.

## Decisão

- ClamAV é um motor **externo**, nunca linkado ao binário.
- Dois mecanismos oficiais, escolhidos por configuração (`auto` tenta nesta
  ordem):
  1. **clamd** por TCP/unix socket, protocolo INSTREAM (mais `PING`/`VERSION`).
  2. **clamscan** como subprocesso, com a amostra enviada por **stdin**
     (`clamscan --no-summary -`), argumentos fixos, sem shell.
- Implementar o cliente do protocolo dentro do NETHR (pequeno e estável) em
  vez de adotar `clamav-client` 2.3.0. Isso permite controlar timeouts,
  limites de resposta (4 KiB), streaming do handle da amostra e não adiciona
  dependência. Reavaliar se o protocolo crescer (ex.: TLS, comandos extras).
- O caminho da amostra nunca é passado como argumento para o ClamAV na
  varredura, evitando injeção de opção e nomes iniciados por `-`.
- `engines.clamav.enabled`/`mode` controlam a seleção; ausência do ClamAV em
  `auto` é `unavailable`, não erro. ClamAV pedido explicitamente e ausente
  torna a cobertura incompleta (spec 004 §2).
- Testes: servidor fake local cobre o protocolo byte a byte; teste de
  integração com ClamAV real via Docker é opcional, gated por variável de
  ambiente, e nunca roda por padrão. Amostra de teste: EICAR sintético.
- Endpoint remoto de `clamd` é permitido por configuração explícita do
  operador; o README/SECURITY documentam que isso envia a amostra ao host
  configurado.

## Consequências

- Isolamento de licença e de falhas: ClamAV pode ser atualizado, ausente ou
  reiniciado sem afetar o build do NETHR.
- O usuário precisa instalar o ClamAV separadamente para esse motor.
- Subprocesso (clamscan) tem custo de spawn e precisa de kill/timeout
  confiável; `clamd` é o caminho recomendado para desempenho.
- Sem detecção proprietária embutida; a cobertura depende das regras do
  usuário e do ClamAV instalado.

## Alternativas consideradas

- **Linkar `libclamav`:** GPL-2.0 e build nativo; rejeitado.
- **Crate `clamav-client` 2.3.0:** avaliado (existe, mantido), mas adiciona
  dependência para um protocolo pequeno e limita o controle de limites;
  rejeitado por ora.
- **Chamar `clamdscan`:** exigiria passar caminho/`--fd` e lidar com opções;
  `clamscan` via stdin é mais simples e seguro. Pode ser adicionado depois.
- **Só usar ClamAV quando já estiver em execução:** reduziria a cobertura em
  máquinas sem daemon; o fallback por subprocesso é explícito e opcional.

## Referências

- https://github.com/Cisco-Talos/clamav
- `specs/004-engines-and-rules.md` §4
- `specs/007-security-and-limits.md` §5
