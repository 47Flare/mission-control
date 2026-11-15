# Servers Manager 1.5.1 — handoff para Atlas

Plugin: `servers-manager`
Branch: `feature/servers-manager`
Versão: `1.5.1`
Wheel: `47flare_servers_manager_plugin-1.5.1-py3-none-any.whl`
SHA-256: `d8237ae251a6c5c1db2bd2e37a1fa477db23cda666327cfa34d7ee15332c4ea4`

A correção implementa o filtro por tipo nas listagens administrativas, preservando pesquisa e os restantes filtros. Não altera schema, associações, permissões ou publicação Registry. A dependência de teste do construtor interno `SuperadminAccountDirectory` foi removida; os testes exercitam o port injetado, e a autorização/injeção do provider é coberta pelos testes oficiais do Core.

Instalar a wheel e aprovar/ativar a versão pelo fluxo host-owned do Plugin Manager. Não foi feita instalação no DEV. Confirmar listagens com `type`, filtros combinados e que a leitura não altera o inventário nem as referências do Registry.
