# NETHR — Especificações

Este diretório é a fonte de verdade dos requisitos do NETHR. Código, testes e
documentação derivam destas especificações; quando a implementação exigir uma
mudança de contrato, a spec muda primeiro (SDD) e a decisão relevante ganha um
ADR em `ADR/`.

## Status

| Spec | Título | Status |
|---|---|---|
| [001](001-product-scope.md) | Escopo, princípios e requisitos | Rascunho para aprovação |
| [002](002-analysis-pipeline.md) | Pipeline de análise, findings e veredicto | Rascunho para aprovação |
| [003](003-cli-contract.md) | Contrato da CLI, saída e códigos de saída | Rascunho para aprovação |
| [004](004-engines-and-rules.md) | Motores de assinatura, status e regras | Rascunho para aprovação |
| [005](005-storage-and-reports.md) | Persistência, histórico e relatórios | Rascunho para aprovação |
| [006](006-mcp-contract.md) | Servidor e ferramentas MCP | Rascunho para aprovação |
| [007](007-security-and-limits.md) | Segurança, limites e modelo de ameaças | Rascunho para aprovação |

Nenhuma dessas specs foi implementada ainda. O estado real de cada capacidade
está na seção **Estado atual** do `README.md` da raiz.

## Convenções

- **MUST / SHALL** = obrigatório; **SHOULD** = recomendado, desvio exige
  justificativa em ADR ou comentário no código; **MAY** = opcional.
- Identificadores: `FR-xxx` requisito funcional, `NFR-xxx` não funcional,
  `SEC-xxx` segurança, `CLI-xxx` contrato de CLI, `MCP-xxx` ferramenta MCP,
  `LIM-xxx` limite de recurso, `ERR-xxx` código de erro.
- JSON de saída tem `schema_version` inteiro (`1` na linha 0.x) e `kind`
  discriminante. Mudanças incompatíveis incrementam `schema_version`; campos
  novos opcionais não incrementam.
- Todo requisito tem critério de aceitação observável (teste, comando ou
  artefato). "Compila" não é critério.
- Fixtures de teste são sintéticas ou o padrão EICAR. Amostras reais de malware
  não entram no repositório.
- Roadmap e fases: [ROADMAP.md](../ROADMAP.md). Decisões: [ADR/](../ADR/README.md).
  Pesquisa e auditoria de ambiente: [docs/RESEARCH.md](../docs/RESEARCH.md).
