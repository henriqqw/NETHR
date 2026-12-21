# ADR-0008 — Veredicto determinístico com cobertura, sem score numérico

Status: proposto · Data: 2026-12-21

## Contexto

Ferramentas de triagem costumam produzir um "risk score" 0–10 ou 0–100. Sem
corpus calibrado, o número é precisão falsa e difícil de explicar. Ao mesmo
tempo, o usuário precisa distinguir "analisei tudo e não achei nada" de "não
consegui rodar o motor" e de "não sei analisar esse formato".

## Decisão

- Cinco veredictos: `clean`, `suspicious`, `malicious`, `unknown`,
  `inconclusive`.
- Precedência determinística: achado `critical` → `malicious`; achado
  `high`/`medium` → `suspicious`; cobertura incompleta → `inconclusive`;
  alguma checagem de detecção concluída → `clean`; senão `unknown`.
- `clean` exige cobertura completa e ao menos uma checagem com poder de
  detecção (motor com regras ou analisador específico de formato). O
  relatório sempre inclui "Absence of detection is not proof of safety."
- Toda decisão tem `policy_version` e `reasons` (findings que determinaram o
  veredicto). Limitações explicam `inconclusive`/`unknown`.
- Sem score numérico na v0.1. Se um score for adicionado no futuro, exige
  corpus de calibração (benignos e maliciosos), pesos versionados e ADR novo;
  nunca substitui os cinco veredictos.

## Consequências

- Resultados explicáveis e estáveis; automação pode confiar em cobertura.
- Defaults conservadores podem gerar `inconclusive` com frequência quando
  motores faltam/regras estão vazias — comportamento honesto e visível.
- Heurísticas precisam de severidade conservadora; `medium` já produz
  `suspicious`, então falso positivo é caro e exige teste.

## Alternativas consideradas

- **Score 0–100 com pesos arbitrários (como YEMU/MAAT):** precisa de corpus;
  falso senso de precisão; adiado.
- **Binário clean/malicious:** perde a diferença entre não detectado, não
  analisável e análise parcial; rejeitado.
- **Só confiar no motor de assinatura:** ignora heurísticas e cobertura;
  rejeitado.

## Referências

- `specs/002-analysis-pipeline.md` §6
- YEMU calibration corpus e MAAT risk score (`docs/RESEARCH.md`)
