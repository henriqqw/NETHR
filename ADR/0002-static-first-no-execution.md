# ADR-0002 — Análise estática primeiro; nunca executar a amostra

Status: proposto · Data: 2026-12-21

## Contexto

O NETHR analisa malware em ambientes de desenvolvimento. Executar amostras no
host é inaceitável e construir orquestração de VM (como YEMU/CAPE) é um
projeto à parte, com hipervisor, rede isolada, snapshots e agentes de guest.
A v0.1 precisa entregar valor real sem essa superfície.

## Decisão

- A v0.1 é exclusivamente estática: ler, decodificar, comparar e reportar.
  Nenhuma amostra é executada, emulada ou interpretada por aplicativo.
- A sandbox dinâmica é um adaptador externo opt-in de Fase 5, nunca o padrão.
  Quando existir, fala com um backend isolado já operado (ex.: API de sandbox
  dedicada), com rede desligada por padrão, snapshot limpo, timeout e
  relatório separando achados dinâmicos.
- Nenhum trait, módulo ou comando de sandbox é criado antes dessa fase. A
  capacidade vive apenas no roadmap e na spec de segurança.
- Análise dinâmica futura exige threat model dedicado e ADR próprio.

## Consequências

- Superfície de risco drasticamente menor: sem `Command` para amostras, sem
  virtualização, sem rede.
- O veredicto não afirma comportamento em tempo de execução; o relatório
  declara a limitação (análise puramente estática).
- Empacotadores/criptografia fortes podem esconder indicadores; isso é uma
  limitação conhecida, não um bug a compensar com execução acidental.

## Alternativas consideradas

- **Emulador leve embutido (Unicorn/YEMU-like):** complexidade alta, falsos
  positivos/negativos e superfície de ataque nova; fora de escopo.
- **QEMU/libvirt embutido:** exige imagens, rede isolada, guest agents e
  manutenção contínua; melhor como backend externo.
- **Executar em container:** containers compartilham kernel; não é isolamento
  suficiente para malware; rejeitado.

## Referências

- `specs/001-product-scope.md` §5
- `specs/007-security-and-limits.md` §9
- YEMU, CAPEv2 (docs/RESEARCH.md)
