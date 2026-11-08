# G31 — Compatibilidade dos plugins com o Core API v1

> Relatório histórico de compatibilidade da G31-I. O contrato foi posteriormente congelado como Core API `1.1.0` em [PLUGIN_CONTRACT_V1.md](PLUGIN_CONTRACT_V1.md). A análise e a decisão abaixo permanecem a evidência dos commits de origem revistos; a G31.1 não adaptou nem copiou os plugins.

## Referências verificadas

HEAD central antes da missão: `3791d0eefb755c1c2e70450e806595683073e4cd`. Os quatro commits indicados existem e são os HEADs das respetivas worktrees, que estavam limpas nesta verificação. Esta análise foi feita diretamente nos objetos Git aprovados; não pressupõe que os documentos dos agentes descrevem integralmente a implementação.

| Plugin | Commit / ponto de entrada real | Incompatibilidade com Core v1 | Adaptação necessária no plugin |
|---|---|---|---|
| Filer | `45e88bab43712c0f48aa5ed93a560616ac5ba347`; `filer_plugin.register(registry, core_api, config)` | Usa `CoreFileAPIv1` específico (`authorize_file_read`, `revalidate_file_read`, `hosting_label`) e `PluginRegistryAPIv1` próprio com mutações diretas (`register_service`, `register_blueprint`, menu, permissão, estado). Não implementa `CorePlugin.register/initialize/shutdown`; escrita parcial no registry não é staged pelo Manager. API version é inteiro `1`; manifesto identifica `filer`, mas anuncia `CoreFileAPIv1`/`PluginRegistryAPIv1`. | Exportar uma factory lazy que devolve um `CorePlugin`; declarar `PluginManifest` SemVer e dependências; usar `PluginContext` para blueprint/menu/permissão. Expor os serviços Filer através de um adapter Core fornecido pelo host e validar/fechar o adapter sem mutações parciais. Não remover as revalidações próprias do serviço. |
| Maily | `9545522a9f5137d29493e836f95b2ba367ca8677`; `maily.register(app, plugin, core_services, ...)` | Não tem objeto lifecycle. Regista blueprints e `app.extensions` diretamente, fora do staging. Manifesto retorna `version: 1.0`, rotas e integrações opcionais. Sem `core_services`, chama `legacy_core_services()`; esse adapter liga-se aos módulos legados. `email_manager`/`settings` são importados ao ativar. Permissões incluem view/manage e CSRF com contratos mais ricos do que a autorização por uma única permissão por blueprint do Manager. | Implementar um `CorePlugin` lazy, nunca usar fallback legado no caminho modular; mapear os serviços de identidade, autorização, sessão/CSRF, clientes, alojamento, configuração, repositório e auditoria para os contratos Core. Segmentar rotas por política ou usar um hook Core de autorização por endpoint. Manter `settings` opcional sem import até ativação. |
| SQL-Eler | `6bad19e0fb561313241b7d91dbdd6e4e1e83a668`; `plugins.sql_eler.load_plugin(core_api, config, ...)` devolve `PluginInstance` | É o mais próximo de factory lazy, mas exige `CorePluginAPI` próprio (`resolve_database_access`, `authorize_database_access`, `record_database_audit`) e não oferece `register/initialize/shutdown`. Criação da blueprint exige `context_provider` separado. Manifesto usa `core_api.major/minor` e janela `[1.0, 1.2)`, diferente do intervalo SemVer v1.0.0 do Core. | Exportar `create_plugin`/factory que consome o Core API v1 e devolve o objeto lifecycle; adaptar autorização/auditoria sem consultar módulos concretos; a blueprint laboratorial deve ser adicionada apenas por `PluginContext` e manter ativação desligada por omissão. Dependência provider/MariaDB permanece opcional e não deve ser instalada/ativada automaticamente. |
| Ticker | `d09b5c43e35d5a62c69f772218d7a1a250acb877`; classe `TickerPlugin` | Não declara manifesto nem API versionada e não implementa lifecycle do host. É um serviço de domínio que recebe store/Core/Support/Mail ports no construtor; não tem rotas. Configuração `enabled`, processamento/entrega automáticos e workers não são equivalentes a `enabled_plugins` do host. Portas Core/Support são distintas dos `AuthorizationService`/`AuditSink` genéricos. Dependência funcional de Maily/Support é injetável, mas deve continuar opcional e sem dependência circular. | Expor um wrapper de lifecycle comum produzido pelo próprio agente; declarar ID `ticker`, SemVer e dependências opcionais/capabilities. Injetar adapters Core, Support e Maily pelo host. Não iniciar workers nem transportes em `initialize`; manter o estado desligado e sem rotas, salvo entrega posterior explicitamente aprovada. |

## Diferenças transversais

- **Identificadores:** Core usa `PluginManifest.name` como ID único. Os IDs observados são `filer`, `maily`, `org.47flare.database-manager` e nenhum ID/API declarado no Ticker. A integração requer IDs canónicos `filer`, `maily`, `sql-eler`, `ticker`.
- **Versões:** Core exige `major.minor.patch` para versão do plugin e limites Core. Maily anuncia `1.0`; Filer usa inteiros; SQL declara uma janela major/minor; Ticker não declara versão.
- **Permissões:** Core v1 usa identificadores `module:action` (por exemplo `files:view`, `email:manage`, `databases:view`). SQL usa `databases.view`; Maily usa nomes de módulo e ação separados; Filer passa objetos de permissão à sua registry; Ticker usa operações em portas. Normalização e metadados de âmbito têm de ser declarados pelo agente, não inferidos pelo Manager.
- **Navegação e rotas:** Core staged aceita menu mappings e blueprints com uma permissão Core obrigatória por blueprint. Maily necessita políticas por rota; Filer e SQL fazem autorização contextual própria; Ticker não monta rotas. O Core tem de evoluir para um hook de autorização de rota com contexto server-side, antes de ligar blueprints multi-permissão.
- **Auditoria/configuração:** Maily espera portas ricas (inclui `get_secret`, repository e CSRF); SQL e Ticker têm sinks e config próprios. Core v1 oferece `AuditSink.emit`, `CoreConfig` namespaced e contextos client/hosting. É preciso adapter explícito; segredos só podem ser obtidos por um serviço Core tipado e nunca expostos no mapping de configuração geral.
- **Falhas/lifecycle:** Filer muta registry diretamente; Maily altera `app.extensions` diretamente; SQL cria provider/service na factory; Ticker constrói serviço/WorkerRuntime no construtor. Só SQL evita parte dos efeitos de import; nenhum fornece integralmente o protocolo lifecycle do Core.

## Decisão G31

**Sem integração funcional dos quatro plugins neste commit.** Forçar adaptação central exigiria quatro loaders de formato diferente, alteraria contratos internos de agentes ou abriria superfícies que o Manager atual não consegue autorizar/stagear com segurança. Isso contraria a API única pedida e pode deixar rotas/serviços parciais. Os quatro commits foram revistos, mas nenhum blob de plugin foi copiado ou ativado. As branches/worktrees dos agentes não foram modificadas.

O Core fornece agora allowlist explícita de IDs confiáveis, estados/diagnósticos sem detalhes de exceções, falha independente por plugin, dependências, SemVer e falha fatal se o commit de rotas Flask não puder ser garantido. O loader é uma factory explicitamente fornecida pelo código host; não há varrimento de diretórios nem import por nome descoberto.

## Contrato de adaptação obrigatório

Cada agente deve entregar o mesmo formato, sem alterações ao Core:

1. `PluginManifest(name, version, api_min, api_max, dependencies)` com IDs canónicos e versões `major.minor.patch`.
2. Factory de import lazy devolvendo um objeto com `register(context)`, `initialize(context)` e `shutdown(context)`.
3. `register` apenas prepara blueprint(s), menus e permissões via `PluginContext`; não altera a aplicação, registry global, filesystem, schema, rede ou workers.
4. Todas as rotas usam o hook de autorização Core com permissão e contexto de recurso resolvido pelo Core. Não confiar em IDs do browser. Blueprints com várias políticas requerem o hook por endpoint antes de integração.
5. Serviços de identidade, delegação, auditoria, configuração/segredos e domínio são adapters tipados entregues pelo Core. Nenhum fallback para `auth.py`, `clients.py`, `settings.py` ou módulos de peers.
6. `initialize` só abre recursos locais autorizados e reversíveis; `shutdown` fecha-os. Qualquer migration, ligação externa, worker ou escrita operacional exige missão própria e não é autorizada por este contrato.
7. Falhas de configuração ou dependências devem ser fail-closed e auditáveis sem conteúdo de exceção/segredos.

## Desacoplamento de `auth.py`

O Core v1 arranca sem importar `auth.py` ou plugins opcionais. O Dashboard legado continua a ter `auth.py` como bootstrap e não foi migrado nesta missão: a sua extração exige primeiro os adapters de identidade/sessão/CSRF e o hook por rota acima, além de testes de preservação de endpoints e CSP. Não é seguro fingir que a nova app mínima já substitui o Dashboard.
