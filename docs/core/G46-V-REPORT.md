# G46-V — Evolução contínua do Dashboard

## Commits e dependências

- G45-V preservado como dependência anterior: `2a3b07eb7deb23935535c63476cfb97f8af724b0` (`G45-V: report admin dashboard parity states`).
- G46-V é apenas o delta dos commits novos desta branch, sem reescrever G45. O SHA final de G46-V é o commit de topo desta entrega.
- Base de trabalho confirmada: `feature/g45-admin-parity`, HEAD G45 `2a3b07e`; sem reset, merge ou alteração da worktree antiga.

## Diferenças exclusivas da G46-V

- `_nav.html`: Overview, Visit website, Switch account, Access through e Sign out passam a usar pares PT/EN no mecanismo visual `.command-pt` / `.command-en` existente.
- `_tool_hub.html` e fallback de `dashboard_modular.html`: estados passam a descrever a interface sem sugerir saúde do fornecedor: “Interface disponível”, “Interface de inventário”, “Integração parcial”, com equivalentes ingleses. Catálogo vazio usa texto neutro “Não há ferramentas disponíveis neste contexto”, sem deduzir falta de permissão ou instalação.
- `dashboard_unavailable.html`: título passa a ser neutro; o conteúdo PT/EN existente descreve a indisponibilidade sem mostrar detalhes internos.
- `tests/test_g46_localization_http.py`: testes HTTP do runner modular verificam PT/EN, preferência e fallback por idioma do browser, Superadmin/cliente/delegado, escopo de navegação, estado 503 e escaping de texto dinâmico.
- Não foi necessária alteração de `tool_catalog.py`: nomes, categorias e descrições já transportam variantes PT/EN. Também não foi alterada a store ou o mecanismo de preferência existente.

## Localização

O mecanismo existente em `static/preferences.js` mantém a preferência `47flare_lang`; quando não existe valor válido, escolhe EN para `navigator.language` iniciado por `en`, PT para os restantes casos. A troca actualiza `document.documentElement.lang`, que controla os spans PT/EN.

Strings cobertas: Overview, Visit website, Switch account, Access through, Sign out, títulos e apresentação de Superadmin/conta, estados dos cards, pesquisa/catálogo (já bilingues) e página de interface indisponível. Valores dinâmicos como o nome da conta continuam a ser escapados pelo Jinja.

## Estados e segurança

- **Interface disponível** significa que a interface/rota existe; não confirma ligação ou estado operacional do serviço.
- **Interface de inventário** identifica uma página de inventário sem afirmar que há dados recentes.
- **Integração parcial** continua distinta das anteriores.
- **Indisponível/dependência em falta** continua a ser expressa na resposta específica HTTP 503 G45; a página é bilingue e não executa operações.
- **Rota ausente** continua 404 e não é publicada no catálogo.
- **Sem permissão** continua a ser filtrado pelo catálogo/guards centrais e não é apresentado como “plugin não instalado”. A shell não revela estados administrativos a clientes/delegados.
- **Plugin desactivado** não é verificável no runner actual: não há plugin opcional descoberto e desactivado. Não foi simulada uma distinção que o backend não fornece.

Menu, pesquisa, pins e acções rápidas continuam a consumir a lista `dashboard_tools` produzida pela autorização/contexto existentes. Não foram alteradas permissões, handlers, autenticação, sessão, plugin manager ou operações reais.

## Testes

Execução em laboratório com `FLAREBO_LAB=1`, `FLAREBO_BOOTSTRAP=modular`, dados sintéticos e `%TEMP%`/`%TMP%` dentro de `devdata`.

- Novos testes G46: **5**, via `dev/run_local.py`.
- Suite combinada G46 + G45 + G44 + catálogo + pins + composição Core: **49 testes passaram**.
- Casos novos cobrem conteúdo PT/EN, fallback válido/inválido do idioma guardado pela expressão do cliente, Superadmin/cliente/delegado, 503 bilingue, escaping de nome dinâmico e ausência de links administrativos para cliente.
- Sem chamadas a serviços externos ou dados reais.

## Matriz curta de paridade e bloqueios

| Área | Estado G46 | Nota |
|---|---|---|
| Shell/navigation | IMPLEMENTADA | PT/EN explícito nos rótulos pedidos; catálogo continua a filtrar rotas/permissões. |
| Pesquisa/catálogo | IMPLEMENTADOS | Nomes, categorias e descrições bilingues; resultados permanecem limitados ao contexto autorizado. |
| Pins/acções rápidas | IMPLEMENTADOS | Labels existentes são bilingues; CSRF e handlers mantidos. |
| Estados dos cards | PARCIAIS | Interface, inventário e integração parcial distintos; disponibilidade em runtime é confirmada na página/HTTP, não inferida da factory. |
| Dependência indisponível | IMPLEMENTADA | Página 503 G45 bilingue; sem detalhe SQL ou acção operacional. |
| Disabled vs. não instalado | NÃO VERIFICADO | Falta um estado de ciclo de vida correspondente no entrypoint modular seleccionado. |
| Monitorização | AUSENTE no modular actual | A rota legacy não está montada; continua oculta/404, fora do âmbito permitido `auth.py`. |
| Páginas administrativas | PARCIAIS | Handlers legacy montados são reutilizados; algumas dependências laboratoriais respondem 503 explícito. |

## Integração futura

Inter pode integrar apenas o delta G46 sobre G45 `2a3b07e`; o commit G45 é pré-requisito e permanece intacto. Preservar os pares PT/EN e o vocabulário “interface disponível” para não dar a entender que o fornecedor foi verificado. Para distinguir plugin desactivado de não instalado será necessário um estado de ciclo de vida fornecido pelo host/loader e testável pelo entrypoint modular; não inferir essa diferença a partir da ausência de rota.
