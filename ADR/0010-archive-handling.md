# ADR-0010 — Arquivos compactados sem extração e com limites

Status: proposto · Data: 2026-12-21

## Contexto

ZIPs são vetor comum de path traversal, symlink escape e archive bombs
(declared/actual descompression muito acima do compactado). Extrair para
disco na triagem cria obrigações de limpeza, permissões e pode consumir
disco/memória. O objetivo da Fase 2 é inspecionar o arquivo compactado, não
descompactá-lo como um gerenciador.

## Decisão

- Na Fase 2, ZIP é listado em memória: nomes, tamanhos compactado/expandido,
  ratio, criptografia, contagem de entradas. Nenhuma entrada é extraída para
  disco.
- Guardas (`LIM-009`): máximo de entradas, tamanho máximo por entrada, total
  descomprimido máximo, ratio máximo, nomes relativos sem `..`, sem caminho
  absoluto, sem symlink. Cabeçalhos podem mentir: limites são aplicados
  também durante leitura/streaming, não só ao metadado.
- Violação de guarda → limitação `ARCHIVE_LIMIT`, análise segue nos campos
  seguros (cabeçalho/hashes), veredicto não pode ser `clean` se a cobertura
  ficar incompleta.
- Sem análise recursiva de entradas na v0.1/Fase 2. Varredura de conteúdo
  interno (YARA/ClamAV) de entradas selecionadas é Fase 4, ainda sem extração
  para disco.
- `zip` crate (9.x) com features mínimas necessárias (leitura/deflate) e
  versão fixada no lockfile. Nenhum `unzip` externo, nenhuma chamada a shell.
- Se extração for necessária no futuro, será para diretório temporário com
  as mesmas guardas, nomes gerados pelo NETHR (não pelos nomes do arquivo),
  limpeza garantida e ADR/spec atualizados.

## Consequências

- Triagem segura de arquivos suspeitos sem risco de encher disco ou escapar
  de diretório.
- Não é possível com a v0.1 "abrir e escanear" anexos internos
  automaticamente; isso é explicitamente Fase 4.
- Parsing de ZIP é superfície de ataque; mitigado por Rust seguro, limites e
  testes com ZIPs malformados.

## Alternativas consideradas

- **Extrair tudo para temp:** simples, mas abre archive bombs e path
  traversal; rejeitado.
- **Chamar `unzip`/`7z`:** depende de binário externo, opções e parsing de
  saída; rejeitado.
- **Só olhar a extensão/tamanho:** não agrega valor; rejeitado.

## Referências

- `specs/007-security-and-limits.md` LIM-009
- `specs/002-analysis-pipeline.md` §3/§5
