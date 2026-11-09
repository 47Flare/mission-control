# G44-V — inventário e paridade do Dashboard

Base observada: G43 `d17633d`; runner de laboratório `dev/run_local.py` com `FLAREBO_BOOTSTRAP=modular`. O runner modular ainda compõe vários ecrãs legados seleccionados pelo host, além da shell modular Core. Isto não é uma shell nova.

## Matriz de inventário

| Área | Estado | Evidência / limite |
|---|---|---|
| Landing `/dashboard/` | IMPLEMENTADO | Shell modular, identidade Core e catálogo filtrado por permissões e rotas montadas. |
| Rotas e métodos dos módulos | PARCIAL | As rotas existentes são servidas pelos mesmos blueprints; o inventário completo de todos os endpoints e métodos ainda não foi comparado automaticamente com o legado. |
| Menu de navegação | PARCIAL | Usa rotas montadas e links de cliente autorizados; links de plugins Core dependem das permissões declaradas no menu do plugin. |
| Pesquisa global | IMPLEMENTADO | Reutiliza `_nav.html`, `preferences.js` e `visible_tools`; só expõe catálogo autorizado e montado. Pesquisa é local no browser, não um endpoint novo. |
| Catálogo de ferramentas | IMPLEMENTADO | Reutiliza `tool_catalog.visible_tools`; estados inventory/partial/operational são apresentados sem alterar handlers. |
| Pins individuais | IMPLEMENTADO | Reutiliza `dashboard_pins` e `dashboard_pin_preferences` através de `core.dashboard_preferences`; escopo por utilizador, conta e acesso delegado. |
| Ações rápidas | PARCIAL | Criar ticket e abrir pins existentes. Outras acções legacy não são migradas. |
| Selecção de conta | PARCIAL | Liga para GET/POST existente `/dashboard/select-account`; a escolha e CSRF continuam em `clients.py`. Não foi acrescentada nova UI de selector. |
| Preferências de idioma/tema | IMPLEMENTADO | Reutiliza `preferences.js` e armazenamento existente no browser; nenhuma store nova. |
| Support / Tickets | IMPLEMENTADO | Handler existente montado no Core; autorização e revogação permanecem no backend. |
| Superadmin | PARCIAL | Catálogo e menu global por rotas disponíveis; fluxos administrativos continuam nos módulos legados. |
| Cliente | PARCIAL | Catálogo construído a partir de links efectivos de `clients.py`; o portal funcional permanece legado. |
| Delegado | PARCIAL | Contexto delegado seleccionável e permissões aplicadas; cobertura funcional aqui centrada em Support. |
| Plugins ausentes/desactivados | IMPLEMENTADO (fail-closed) | Rotas não montadas não entram no catálogo; rota SQL-eler ausente responde 404. Um plugin ausente não é apresentado como funcional. |
| Interfaces administrativas | PARCIAL | A maioria continua fornecida pelos módulos legados montados; não foi feita migração de handlers ou gestão de cada interface. |

## Alterações desta entrega

- Registada no Jinja a capacidade `core_path_available`, baseada no mapa Flask activo, para a shell modular.
- A navegação administrativa passa a incluir apenas rotas presentes; menu de plugins continua sujeito à autorização Core.
- A selecção de conta aparece na shell quando há contexto e a rota existe, usando o handler POST existente.
- Testes HTTP pelo entrypoint real `dev/run_local.py` cobrem Superadmin, cliente, delegado, pesquisa, pins, CSRF, selecção, revogação, rota ausente e sessão anónima.

## Limitações e contrato para Inter

- Não há endpoint de pesquisa no backend nem necessidade de o criar: o catálogo devolvido no HTML é a lista de destinos autorizados, e a pesquisa filtra essa lista no browser.
- O selector de conta continua a depender da página e do POST de `clients.py`; a shell fornece acesso à rota, sem duplicar a lógica de contexto.
- Este trabalho não alterou loader, distribuição de plugins, OAuth, ciclo de sessão, implementações internas de plugins, nem operações reais.
- A matriz é de inventário funcional limitado; não declara paridade integral nem compara todas as páginas legacy e todas as combinações de permissões.
- Contrato backend adicional: nenhum bloqueio identificado para as prioridades implementadas. Para uma futura migração integral, Inter/Forge terão de expor um catálogo de rotas/capacidades sem duplicar autorização, e fornecer estados explícitos para plugins ausentes/desactivados quando a UI necessitar de diagnosticar a diferença.
