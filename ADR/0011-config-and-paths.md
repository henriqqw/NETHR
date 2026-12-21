# ADR-0011 — Home, configuração TOML e escrita atômica

Status: proposto · Data: 2026-12-21

## Contexto

CLI e MCP precisam concordar sobre onde ficam banco, regras e configuração
sem criar estado global escondido. Testes precisam rodar isolados e não
tocar os dados reais do usuário. O usuário precisa sobrepor defaults sem
editar arquivos do sistema.

## Decisão

- Resolução do home: `--home` > `NETHR_HOME` > diretório local de dados da
  plataforma (`directories`: `data_local_dir()/nethr` no Windows; XDG no
  Linux). Testes usam `tempfile` + `NETHR_HOME`.
- Estrutura: `<home>/nethr.db`, `<home>/rules/{active.json,sets/...}`,
  `<home>/logs/` opcional. Relatórios renderizados não são persistidos em
  `<home>`; `--output` escreve onde o usuário pedir.
- Configuração: `--config` > `NETHR_CONFIG` > `<home>/config.toml` >
  defaults, em TOML (`toml` crate 1.2.3). Precedência por chave: flag CLI >
  ambiente > arquivo > default.
- Chave desconhecida no arquivo é erro (`E_CONFIG`) — falha cedo contra typo.
  Valores inválidos idem. O arquivo de exemplo vive em `specs/007` §6 e no
  README quando a implementação existir.
- Escrita de arquivo do usuário (`--output`): temporário no mesmo diretório +
  sync + rename; sobrescrita exige `--force`. Banco e regras são escritos
  apenas em `<home>`.
- Logs vão para stderr por padrão; `NETHR_LOG`/`--verbose` ajustam filtro.
  Sem arquivo de log rotativo na v0.1.
- Nenhuma variável de ambiente por chave de configuração na v0.1.

## Consequências

- Isolamento de testes e previsibilidade para agentes.
- Um `--home` vazio cria banco/estrutura sob demanda; a ausência de config
  não é erro.
- Usuário que quiser config global usa arquivo em `<home>`; por projeto, usa
  `--config`/`NETHR_CONFIG`.
- `directories` é dependência pequena; evita reinventar regras de paths do
  Windows/Linux.

## Alternativas consideradas

- **Config em JSON/YAML:** TOML é mais legível e já padrão em ecossistema
  Rust; YAML traria mais ambiguidade/parser; rejeitado.
- **Banco no diretório atual:** polui projetos e dificulta o MCP (cwd
  variável); rejeitado.
- **Variáveis de ambiente para tudo:** difícil de descobrir/auditar; flags e
  arquivo bastam.
- **Ignorar chaves desconhecidas:** mascara erros de digitação; rejeitado.

## Referências

- `specs/007-security-and-limits.md` §6
- `specs/005-storage-and-reports.md` §1
