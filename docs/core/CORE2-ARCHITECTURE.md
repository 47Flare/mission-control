# Core 2.0 — arquitetura atual

> **Estado operacional:** arquitetura/contratos neste documento foram atualizados em snapshots históricos. Para release, plugins, URLs e disponibilidade atuais, consultar [`../ECOSYSTEM_GUIDE.md`](../ECOSYSTEM_GUIDE.md); verificar release ativa antes de operar.

**Estado de referência: 12-11-2026.** Este documento descreve o código existente e separa as interfaces de laboratório da composição standalone publicada.

## Responsabilidades

- **Core:** identidade autenticada, sessão, contexto de conta, autorização, CSRF, auditoria, catálogo de pacotes/serviços e composição confiável.
- **Plugin:** lógica de domínio, validação funcional e recursos próprios. Não cria identidade, sessão, permission engine nem identidade de conta paralelos.
- **Composition root:** escolhe fontes confiáveis, dependências, portas, configuração, permissões e conjunto ativo. A instalação de um package nunca o ativa por si.

O BO antigo e o Core standalone são hosts distintos. A composição standalone usa a sua própria raiz privada e SQLite; não importa `auth.py` nem reutiliza a base operacional do BO.

## Composição de plugins

O percurso implementado na biblioteca Core é:

1. O host fornece um catálogo explícito de `PluginSource` e IDs confiáveis.
2. O registry valida manifesto e compatibilidade; não pesquisa diretórios nem importa entrypoints arbitrários.
3. O loader verificado confirma a distribuição, entry point, manifesto e ficheiros instalados. O import é lazy.
4. `PluginManager` chama `register(context)` numa nova aplicação, acumula rotas, políticas, permissões e navegação e valida colisões.
5. O guard Core protege cada pedido plugin com identidade, autorização e CSRF para métodos mutáveis. O host só recebe uma aplicação após composição concluída.
6. `initialize` e `shutdown` gerem apenas recursos reversíveis definidos pelo plugin. Uma composição ativa não é alterada por hot-unload.

Referências de implementação: `core/contracts.py`, `core/plugin_registry.py`, `core/plugin_sources.py`, `core/plugins.py`, `core/plugin_distributions.py`, `core/dashboard.py` e `core/dashboard_shell.py`.

## Identidade, isolamento e interfaces

O host deriva `Identity` da sessão. `ClientContext` e `HostingContext` são resolvidos no servidor. O browser não determina a conta ativa nem a propriedade do recurso. O Core aplica autorização em cada rota plugin; uma decisão de autorização não substitui CSRF.

Cada `PluginSource` declara `port_keys`. O manager entrega apenas as portas explicitamente permitidas para aquele plugin, numa vista imutável. Isto reduz acesso acidental entre plugins, mas **não é uma sandbox**: plugins carregados executam no mesmo processo Python e têm de ser código confiável e revisto. Uma porta sensível deve fornecer operações tipadas já limitadas ao contexto e aos recursos autorizados; não entregar uma ligação SQLite/Core genérica.

Não existe ainda uma porta Core uniforme para persistência própria de plugins. Até existir, o host tem de aprovar e fornecer um adapter isolado por plugin. O plugin não deve escrever diretamente na SQLite operacional do Core nem ler a configuração ou os dados de outro plugin.

## Contratos e catálogo

O contrato do plugin está em `PLUGIN_CONTRACT_V1.md`; o manifesto anuncia identidade/versão, intervalo Core, dependências, funcionalidades, permissões, serviços, navegação, configuração, integrações de email e ações futuras. Permissões próprias podem ser vazias. `core:authenticated` permite uma rota autenticada no contexto Core, não concede administração.

Os conceitos de produto são distintos:

- `features` descreve funcionalidades e participa na seleção de pacotes;
- `permissions` anuncia capacidades que o host pode autorizar por utilizador;
- `services` descreve integrações/serviços do plugin; não provisiona recursos;
- `navigation` regista entrada PT/EN e a rota correspondente.

O Dashboard Core transforma as entradas de navegação autorizadas em ferramentas de menu/pesquisa/cartões/pins. O menu e o cartão são apresentação; as rotas continuam protegidas no backend.

## Pacotes e serviços

O Core versiona pacotes e associa cada conta a uma versão concreta. Uma edição cria versão nova; não muda atribuições anteriores. Features e capacidades são campos diferentes. O pacote estabelece o teto contratado; não cria grants individuais. A autorização continua a exigir identidade, associação, estado, capacidade disponível, grant individual e ausência de `deny`.

O catálogo de serviços e as associações de conta mantêm registos administrativos. Associar um serviço não executa provisionamento remoto. O manifesto pode anunciar IDs, mas a sincronização automática do manifesto com o catálogo de serviços ainda não é um contrato operacional geral.

O Resource Registry v1 oferece um índice Core genérico de recursos e relações para fornecedores e consumidores autorizados. A fonte administrativa existente continua a governar contas, serviços e `core_servers`; os servidores são projetados com ID/nome apenas. O store dedicado do Registry não contém endpoints, credenciais nem tabelas operacionais de plugins. Scopes de descoberta pertencem à allowlist do host; consultar o Registry não dá autorização para executar operações.

Ver `PLUGIN_PACKAGES_SERVICES_V1.md` e `docs/core/CORE2-PHASE-B.md`.

## Estado de implementação

| Área | Código existente | Estado operacional atual |
|---|---|---|
| Manifesto e Plugin Registry | Parser, validação, projeção de fontes aprovadas, testes | Implementado na biblioteca Core |
| Factory e loader | Composição nova, lazy loading e verificação de distribuição | Implementado e exercitado em laboratório/fixtures |
| Autorização e CSRF de rotas plugin | Guard por pedido, política explícita por rota/método | Implementado e coberto por testes sintéticos |
| Navegação para shell Core | `add_menu_item`; shell usa entradas autorizadas para menu, pesquisa, cartões e pins | Implementado na composição modular; depende de plugin ativo no host |
| Pacotes e associação de serviços | Catálogos, versões, associações administrativas e validação de capacidades/features | Implementado no Core 2.0 Phase B; não executa provisioning |
| Integração manifesto → pacotes | Features/permissões ativas são consultáveis pelo host para validação de pacote | Implementada na rota Phase B; o standalone usa catálogo aprovado pelo host |
| Integração manifesto → catálogo de serviços | O manifesto anuncia serviços; criação/associação permanece configuração Core | Parcial; não há sincronização automática de catálogo |
| Ciclo de estado no Plugin Manager | Estado pretendido/aplicado e revogação antes de composição nova | Implementado em harness/laboratório; não existe hot-unload |
| Instalação/remoção de artefactos | Journal e worker offline com catálogo aprovado | Demonstrado em laboratório; não é instalador operacional publicado |
| Plugins na instância standalone publicada | `create_standalone_app` carrega apenas distribuições e IDs explicitamente aprovados pelo host; estado Plugin Manager persiste separado | Implementado; o plugin de referência foi instalado, ativado, removido e reinstalado no DEV. Não implica que outros plugins estejam aprovados ou instalados |
| Templates de email comuns | Convite Core usa mailer transacional do host | Não existe API plugin reutilizável nem catálogo central de templates |
| Armazenamento próprio de plugin | `plugin_ports` permite adapter host-owned isolado | Não existe storage port genérica implementada |
| Resource Registry e administração por conta | Extensão opcional `resource_registry` v1; `context.resources` com registo, relações, descoberta por conta/permissão e lifecycle por época; leituras de plugin em contexto Superadmin account-scoped | Registry v1 publicado no standalone DEV; extensão de contexto administrativo está implementada nesta branch, pendente de publicação. Revalida `admin:accounts:view` e contexto host-approved em cada pedido, respeita scopes allowlisted e audita leituras. Não é storage operacional de plugins nem API REST. Ver `PLUGIN_RESOURCE_ADMIN_CONTEXT_V1.md` |
| Ações de assistente | `ai_actions` v1 e extensão separada `assistant_actions` | `ai_actions` continua metadata; ações tipadas/broker são experimentais, sem endpoint, confirmação persistente ou handoff; ver `PLUGIN_ASSISTANT_ACTIONS_EXPERIMENTAL.md` |

O Plugin Manager standalone é limitado pelo catálogo privado e aprovado pelo host. Uma wheel presente não é suficiente para a carregar; o host tem de autorizar a distribuição e a sua chave.

## Compatibilidade futura com Android e iOS

O Atlas prevê aplicações oficiais Android e iOS para administradores e clientes, ligadas ao mesmo Core, serviços e plugins usados pelo Atlas Web. A interface Web deverá ser reutilizada tanto quanto possível, com Capacitor ou tecnologia equivalente a escolher mais tarde. Esta é uma direção permanente de compatibilidade; não significa que exista hoje uma API REST completa, cliente móvel ou transporte push operacional.

No desenvolvimento atual:

- Mantém lógica de negócio, autenticação, autorização e validação no Core ou no plugin, atrás de contratos reutilizáveis; não deixes a interface Web ser a única forma de executar uma operação.
- Plugins devem expor operações através das APIs/serviços autorizados do Core e receber do Core a identidade e o contexto de conta. Não criem autenticação web ou móvel paralela.
- Interfaces novas devem ser responsivas e utilizáveis por rato, teclado e ecrãs táteis, sem carregar assets ou dependências desnecessários.
- Tarefas demoradas devem ter execução e estado independentes do ciclo de vida da página. Fechar ou suspender o navegador não pode cancelar silenciosamente backups, restauros ou outros trabalhos aceites.
- Preserva contratos de eventos autorizados como possível base para notificações futuras, incluindo push e som personalizado. `events` continua metadata até existir um event bus operacional; não implementar push nesta fase.
- Não feches a arquitetura de autenticação à futura possibilidade de a app funcionar como segundo fator, com credenciais criptográficas protegidas pelo dispositivo e confirmação biométrica. Não implementar agora autenticação móvel, passkeys ou APIs nativas.
- Evita dependências exclusivas de APIs do browser quando uma operação de domínio puder ser fornecida por um serviço. Não migres Flask/Python nem escolhas agora a tecnologia de app.

Estas regras orientam trabalho novo. Não exigem reescrever plugins existentes nem interromper missões em curso.

## Referências permanentes

- `PLUGIN_DOCUMENTATION_INDEX.md` — índice e estados dos contratos.
- `PLUGIN_MIGRATION_GUIDE_V1.md` — migração de módulos do BO.
- `PLUGIN_PERMISSIONS_ISOLATION_V1.md` — autorização, grants e isolamento.
- `PLUGIN_PACKAGES_SERVICES_V1.md` — ligação a pacotes e serviços.
- `PLUGIN_INSTALL_UNINSTALL_V1.md` — ciclo de distribuição e operação.
- `PLUGIN_SDK_V1.md` e `sdk/README.md` — SDK mínimo e exemplos executáveis.
- `CORE2-FOUNDATION.md` e `CORE2-PHASE-B.md` — base de dados, administração e publicação DEV.
- `PLUGIN_AGENT_START_HERE.md` — requisitos atuais para plugins compatíveis com a futura integração móvel.
