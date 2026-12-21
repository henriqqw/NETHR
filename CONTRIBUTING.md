# Contribuindo com o NETHR

O NETHR é um projeto CLI-first de análise estática de malware em Rust. Antes
de contribuir, leia `README.md`, `specs/README.md`, `ARCHITECTURE.md`,
`ROADMAP.md` e os ADRs relevantes.

## 1. Estado atual

Fase 0: especificação. Não há código ainda. O primeiro trabalho de
implementação é o Gate G0 (`ROADMAP.md`), seguido da Fase 1.

## 2. Fluxo obrigatório

1. **AUDIT** — leia o código/specs existentes e o ambiente; não presuma.
2. **SPECIFY** — descreva requisito, contrato, riscos e critérios de
   aceitação. Mudança de contrato começa em `specs/` ou `ADR/`.
3. **DESIGN** — decida o desenho e registre decisão relevante em ADR.
4. **IMPLEMENT** — incremental, TDD (red → green → refactor), sem stubs.
5. **VERIFY** — `fmt`, `clippy -D warnings`, testes, build release, checagens
   de segurança aplicáveis. Registre os resultados reais.
6. **DOCUMENT** — atualize README/specs/ARCHITECTURE/TECH_STACK/TESTING/
   CHANGELOG conforme a mudança.

## 3. Regras do projeto

- **Nome:** o produto, binário, crate, namespace e documentação usam **NETHR**.
  Não usar `MALSCAN` em nenhum lugar.
- **Nunca executar amostras.** Nem no código, nem em teste, nem em script.
  Fixtures sintéticas ou EICAR montado em teste; nunca malware real no repo.
- **Sem atalhos:** nada de módulo vazio, stub, `todo!()`, mock permanente de
  integração real, teste ignorado sem justificativa.
- **Sem validação fictícia:** não declarar comandos, testes ou resultados que
  não foram executados. Se não deu para verificar, diga exatamente o quê.
- **Sem `unsafe`.** O crate usa `#![forbid(unsafe_code)]`; exceção exige ADR.
- **Erros são valores.** Sem `unwrap`/`expect` em caminho de entrada de
  usuário/arquivo; erros esperados têm código estável (spec 003).
- **Dependência é decisão.** Nova crate exige justificativa em `TECH_STACK.md`
  (o que resolve, licença, MSRV, manutenção, build) e ADR se afetar
  arquitetura/segurança/licença.
- **Contrato é contrato.** Mudar JSON, CLI, exit codes ou ferramentas MCP
  exige atualizar a spec, os testes e o `CHANGELOG.md`; mudança incompatível
  incrementa `schema_version`.
- **Documentação sincronizada.** Spec/ADR descrevem o presente. O que está
  planejado fica marcado como fase futura.
- **Limites e segurança** não são opcionais: toda entrada nova respeita
  `LIM-xxx` e a política de caminhos; todo texto derivado de amostra é
  sanitizado/escapado.

## 4. Estilo de código

- Rust, edição 2024; MSRV 1.95.
- `snake_case` para funções/variáveis, `PascalCase` para tipos, `SCREAMING_
  SNAKE_CASE` para constantes.
- Funções pequenas, nomes por intenção, erros tipados por módulo, composição
  sobre herança. Complexidade-alvo O(n) ou O(n log n) quando aplicável.
- Comentários apenas para o não óbvio (formato, invariante, motivo de um
  limite); sem narrar o código.
- Sem `println!` no núcleo; saída via renderizadores, logs via `tracing`.
- Código e identificadores em inglês; documentação e mensagens de projeto em
  português. Mensagens da CLI/JSON de contrato em inglês (spec 003).
- Módulos seguem `ARCHITECTURE.md`; `cli`/`mcp` não contêm regra de negócio.

## 5. Testes

- TDD: teste primeiro quando possível; bug corrigido nasce com teste que o
  reproduz.
- `cargo test --workspace --locked`, `cargo clippy --workspace --all-targets
  -- -D warnings`, `cargo fmt --all -- --check`.
- Testes unitários sem rede e sem tocar o home real; use `tempfile` +
  `NETHR_HOME`.
- Teste de integração real com ClamAV é opcional (`NETHR_TEST_CLAMAV=1`) e
  nunca falha por ausência de Docker/ClamAV.
- Detalhes e matriz de segurança em `TESTING.md`.

No Windows, o toolchain pode estar fora do PATH:

```powershell
$env:Path = "C:\Users\caosdev\.cargo\bin;$env:Path"
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
cargo build --release --locked
```

## 6. Commits e PRs

- Commits pequenos, focados e com mensagem no imperativo
  (`scan: add ELF section entropy finding`); referencie spec/ADR/issue quando
  houver.
- Um PR deve conter: mudança, testes, docs atualizadas, resultados das
  verificações executadas e limitações conhecidas.
- Não misture refatoração ampla com mudança de comportamento no mesmo PR sem
  necessidade.
- Revisão verifica: aderência à spec, limites/segurança, determinismo,
  tratamento de erro, ausência de stub/mock permanente e sincronia de docs.

## 7. Licença e contribuições

A licença do projeto será definida antes da Fase 1 (recomendação:
`MIT OR Apache-2.0`). Contribuições serão aceitas sob a licença adotada; o
arquivo `LICENSE` e a seção correspondente no README serão adicionados junto.
Não inclua código de terceiros sem licença compatível e atribuição.
