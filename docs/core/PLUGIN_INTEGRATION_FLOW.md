# Fluxo de integração de plugins no Core

**Referência estável:** contrato v1.0 em `feature/atlas-plugin-contract-v1` (`1d110fb47fc67bb8bc19a2bd4b46d3e18dd68e09`) e SDK standalone validado em `feature/atlas-plugin-standalone` (`8e464ff0d9d9ece0dce2c86c896c7f9f9f2aeee5`). A integração não exige alterações ao Core por plugin.

## Princípio

**Plugin anuncia → Core valida e integra → Core resolve cliente, utilizador e recurso → Core autoriza → plugin executa a lógica funcional.**

O manifesto descreve capacidades; não concede acesso. O Core deriva a identidade e a conta da sessão e das associações atuais. O browser, uma ação de assistente ou um identificador no URL não são prova de autorização. O plugin confirma novamente que o recurso pertence ao contexto autorizado e aplica as suas regras de domínio.

## Fluxo de desenvolvimento e carregamento

1. Criar branch e worktree próprias a partir da referência indicada em `PLUGIN_AGENT_START_HERE.md`.
2. Isolar lógica reutilizável do antigo BO; não importar `auth.py`, tabelas internas, rotas ou templates centrais.
3. Declarar no `manifest.json` identificador, versão, intervalo Core, funcionalidades, permissões opcionais, serviços, navegação e configurações que o plugin efetivamente usa.
4. Implementar factory lazy e `register(context)`. Registar blueprints e políticas por rota/método através do `PluginContext`; registar navegação PT/EN através da API pública.
5. Construir uma wheel reproduzível e testar num ambiente descartável, com serviços, utilizadores, contas e recursos sintéticos.
6. Um host aprova explicitamente a distribuição e a chave de instalação. O loader verifica wheel, manifesto e entry point; instalar não ativa. O plugin só é importado quando o host o permite.
7. O Core compõe rotas e menus antes de servir tráfego. Cada pedido volta a passar pelo middleware de sessão, autorização e CSRF.

O loader standalone e a instalação/ativação/remoção do plugin de referência foram exercitados no DEV. A aprovação do host continua explícita; não há descoberta automática de packages.

## Declarações e integração

| Declaração | Efeito atual no Core | Limite |
|---|---|---|
| `features` | Pode ser apresentada e escolhida como funcionalidade de pacote quando a composição Core a anuncia. | Não é permissão nem grant. |
| `permissions` | Regista capacidades namespaced usadas nas políticas de rotas e no autorizador. Pode ser uma lista vazia. | A declaração não concede a capacidade a utilizadores. |
| `services` | Identifica serviços oferecidos pelo plugin; a Fase B permite registo/associação lógica. | Associar não provisiona alojamento, email ou outro serviço externo. |
| `navigation` | O menu autorizado entra no shell Core, pesquisa, cartões e pins. | É apresentação; o backend continua a proteger o endpoint. |
| `configuration` + `configuration_schema` v1 | O Core apresenta formulário genérico por plugin ativo, valida campos e guarda valores no store privado; segredos cifrados só são lidos pelo plugin proprietário. | A versão instalada cobre configurações de plugin no âmbito suportado pelo contrato v1. Os âmbitos Core/conta/utilizador do branch local de consolidação ainda não substituem este contrato. |
| `email_integrations`, `email_templates`, `events` | Podem constar do manifesto. | São metadata no contrato standalone atual; não ativam um mailer comum, renderer de templates ou event bus. |
| `ai_actions` | Campo de compatibilidade/metadata v1. | Não autoriza nem executa uma ação. |
| `assistant_actions` | Extensão tipada experimental; ações podem ser derivadas do catálogo aprovado em memória. | Sem endpoint público de descoberta/execução, confirmação persistida ou executor. Não é API estável para agentes. |
| `resource_registry` v1 | Extensão aditiva opcional; tipos/relacionamentos declarados, store privado de referências, `context.resources` e filtros por conta/permission. | Implementado no standalone DEV; scopes de leitura exigem allowlist host-owned. A extensão de leitura administrativa por conta está implementada nesta branch, pendente de publicação. Sem REST. Ver `PLUGIN_RESOURCE_ADMIN_CONTEXT_V1.md`. |

O host mantém a allowlist de distribuição, os portos permitidos e a composição ativa. O plugin recebe apenas os portos aprovados em `PluginSource.port_keys`. Os plugins executam no mesmo processo Python: essa composição limita capacidades acidentais, não isola código malicioso.

## Autorização por operação

Antes de devolver ou alterar um recurso, o backend verifica, conforme o tipo de operação:

1. sessão e identidade ativa;
2. conta atual resolvida pelo Core e associação ativa do utilizador;
3. capacidade declarada e plugin ativo/compatível;
4. direito do pacote e serviço associado, quando aplicáveis;
5. grant individual atual e overrides; `deny` prevalece e `allow` não cria grant;
6. tipo, propriedade e estado do recurso dentro da conta;
7. CSRF em métodos mutáveis.

Uma permissão revogada bloqueia novos pedidos. O plugin deve repetir a validação de propriedade imediatamente antes de um efeito externo. Não confiar em cards, menus, `account_id`, `resource_id`, `permission` ou `plugin_id` enviados pelo browser.

## Configurações, segredos e dados próprios

Para a configuração v1, o plugin declara esquema e labels; o Core renderiza e valida o formulário, exige sessão Superadmin, autorização e CSRF, audita sem guardar valores secretos e oferece ao plugin uma leitura namespaced. A credencial nunca regressa ao browser. Alterar o esquema ou ativar uma extensão experimental de configuração requer revisão do contrato e dos stores; não alterar o schema v1 silenciosamente.

O Resource Registry v1 indexa referências e metadata allowlisted; não substitui a store operacional do plugin. A base Core DEV indicada em [`DEVELOPMENT_HOME.md`](../DEVELOPMENT_HOME.md) inclui `core.plugin_storage` para SQLite privado por plugin, `core.account_context` para contexto de conta Superadmin autorizado e `context.resources.own_services(...)` para resolver associações ativas do provider. O acesso às portas continua condicionado à allowlist host-owned da distribuição. Não abrir a SQLite do Core nem dados de outros plugins.

## Pacotes, serviços e lifecycle

Pacotes têm versões imutáveis e representam um teto de funcionalidades/capacidades da conta; grants individuais continuam separados. Serviços são referências administrativas, não comandos de provisionamento. O Resource Registry associa cada referência a um serviço ativo e filtra descoberta pela conta/permission; a relação não executa provisioning. O modelo existente `core_servers` continua fonte de verdade para servidores Core e é projetado sem endpoint/notas. Recursos externos só podem ser usados por adaptadores explicitamente fornecidos e autorizados pelo host.

Instalação não ativa. Ativação, desativação e remoção são aplicadas numa composição controlada; não há hot-unload seguro de rotas. Desativar/remove retira a navegação e capacidades da composição. O lifecycle do host revoga grants quando existe revogador configurado. Dados pertencentes ao plugin e auditoria não são apagados implicitamente; reinstalação não restaura grants. O plugin deve libertar recursos em `shutdown` e não executar migrations ou chamadas externas durante imports.

## Exemplos de integração (cenários sintéticos)

- **Domainer:** declara `domain` e relação namespaced com `hosting` (ou outro tipo aprovado); regista referências através do Registry, que confirma associação do serviço, conta e ownership da origem. Não consulta dados do Filer. Integração de plugin real ainda não foi feita.
- **Maily:** declara gestão de caixas/domínios e configuração de ligação. O Core autoriza a conta e a capacidade; o plugin valida domínio, limites e mailbox. A ligação real ao Stalwart não é criada por declarar um serviço.
- **Ticker:** declara ticket view/create/reply/manage, navegação e configuração IMAP/SMTP. O Core valida utilizador, conta, ticket e capacidade; o plugin administra mensagens e caixa de suporte. Não modificar o Core para adicionar campos específicos ao Ticker.
- **Filer:** declara `hosting`, consulta `server` Core através do scope do host e associa o alojamento ao servidor com relação própria. Antes de operar, volta a obter o recurso autorizado e aplica isolamento de caminhos/agente. Não aceita caminhos absolutos arbitrários do browser.
- **SQL-eler:** recebe uma referência de base associada à conta; o plugin limita consultas, duração e volume e aplica o modo de acesso aprovado. Não expor SQL, ligação ou esquema de outra conta.
- **Kiki futura:** poderá propor uma ação registada por um plugin. O Core terá de validar identidade, conta, plugin ativo, parâmetros, permissão, recurso e confirmação vinculada à operação antes do dispatch; o plugin valida propriedade e regras de domínio novamente. Atualmente só há contrato experimental de metadata/descoberta interna, não execução segura. Nenhum modelo decide autorização.

Exemplo conceptual de criação de mailbox, sem chamada real: descobrir ação aprovada → verificar conta e domínio → consultar capacidade/limite do serviço → pedir campos em falta → apresentar resumo e pedir confirmação → revalidar autorização e confirmação no backend → executar pelo plugin → auditar resultado. Falta de autorização, plugin inativo ou recurso pertencente a outra conta termina em recusa.

## Estado dos contratos e testes

| Capacidade | Estado | Referência de implementação/validação |
|---|---|---|
| Plugin Contract e SDK v1 | Estável; compatibilidade exercitada por exemplo e wheel. | `PLUGIN_CONTRACT_V1.md`, `PLUGIN_SDK_V1.md`, `sdk/README.md`, `sdk/examples/47flare_core2_reference_plugin/`. |
| Loader aprovado, navegação e ciclo do plugin de referência | Implementado e exercício de lifecycle DEV registado. | `releases/atlas-reference-plugin-standalone.md`; `core/standalone.py`, `core/plugin_distributions.py`. |
| Pacotes, associação de serviços, gestão de clientes | Implementado na Fase B e incluído na ancestry da release de código `451db80`; serviço permanece lógico. | `CORE2-PHASE-B.md`; `tests/test_core2_phase_b.py`. |
| Configuração genérica de plugin e segredo cifrado | Implementado no standalone na release `451db80`. | `PLUGIN_CONFIGURATION_V1.md`; `tests/test_plugin_configuration.py`. |
| Resource Registry v1 e descoberta autorizada | Implementado/publicado no DEV; extensão de leitura administrativa por conta implementada nesta branch, pendente DEV. | `PLUGIN_RESOURCE_DISCOVERY.md`, `PLUGIN_RESOURCE_ADMIN_CONTEXT_V1.md`; `tests/test_core_resource_registry.py`. Sem REST. |
| Permissões granulares por tipo/recurso e settings multi-scope | Existem na branch local `feature/atlas-core2-consolidation`; não foram reconciliadas na release e não são validadas neste contrato v1. | `CORE2-CONSOLIDATION-AUDIT.md` e `CORE2-PHASE3-PERMISSIONS.md` na branch local. |
| Event Store, publisher e subscriptions | Código e testes sintéticos na branch local; sem composição operacional no standalone, worker, replay ou retenção. | `CORE2-MAIL-OUTBOX.md` e `CORE2-CONSOLIDATION-CONTRACTS.md` na branch de consolidação. |
| Outbox/email/templates comuns | Primitivas locais de outbox, renderer e templates; não afirmar submissão/entrega SMTP nem integração com plugins. Convite atual continua no mailer host existente. | `CORE2-MAIL-OUTBOX.md`, `CORE2-MAIL-SETTINGS-INTEGRATION.md` na branch local. |
| API REST/OpenAPI | Fase B expõe endpoints autenticados para clientes/pacotes/serviços; o OpenAPI completo e GET de contas read-only são incrementos locais, não parte da release `451db80`. | `CORE2-PHASE-B.md`; `docs/api/openapi-v1.yaml` existe apenas na branch de consolidação. |
| Preferências e definições pessoais | Pins, idioma e tema existem; não há página pessoal abrangente nem fluxo self-service de alteração de email e recuperação 72 h. | `CORE2-ARCHITECTURE.md`. |
| Storage próprio por plugin | Implementado/testado nesta branch; ainda não publicado no DEV. | `core.plugin_storage`, SQLite privado por plugin; `tests/test_plugin_storage.py`; `PLUGIN_HOST_CAPABILITIES_V1.md`. |
| Contexto Superadmin e associação de serviço própria | Implementado/testado nesta branch; ainda não publicado no DEV. | `core.account_context`; `context.resources.own_services(...)`; `tests/test_core_account_context.py`, `tests/test_core_resource_registry.py`. |
| Ações Kiki | Experimentais; sem OpenAI, endpoint de execução, confirmação persistida ou executor. | `PLUGIN_ASSISTANT_ACTIONS_EXPERIMENTAL.md`. |

Executar a suite com `FLAREBO_LAB=1` e dados sintéticos. A suite não comprova instalação, autenticação ou entrega SMTP no CT. Antes de publicar uma versão que inclua migrations ou composição de novos stores, criar backup consistente de cada SQLite, validar o rollback e testar HTTPS e autorização na instância DEV.
