# Core 2.0 — auditoria de consolidação Atlas

Data da auditoria local: 2026-11-12
Branch de trabalho: `feature/atlas-core2-consolidation`
Base local: `2bd81f64e6aad1d12f3f29e985b77d405f89dd88`
Último código Core 2.0 com publicação registada: `dcce9ec57788527e72b523384c819da6edfa1fc1`.

## Limite de evidência operacional

O registo `docs/core/releases/atlas-core2-f798af3-to-dcce9ec.md` declara a release `atlas-core2-foundation-dcce9ec`, no CT 47000, unidade `47flare-core-standalone.service`, com Core Admin schema 5 e integridade SQLite `ok`, em 2026-11-12. Este é o último estado documentado, não uma confirmação do estado atual.

Foi tentada uma leitura não destrutiva pelo acesso `node1.ps1` documentado em `INFRASTRUCTURE.md`; o `plink` foi recusado pelo ambiente Codex com `Network error: Permission denied`, antes de qualquer comando remoto. Não se tentou outro canal. Por isso, nesta auditoria não foi possível confirmar o symlink/WorkingDirectory atual, o processo, a SQLite operacional efetiva, a versão atual do esquema, o estado das migrations, nem a sessão real do Dashboard. Não executar migrations ou publicar até uma nova confirmação operacional autorizada.

## Matriz

| Componente | Implementado no código desta base | Documentado | Em falta ou evidência em falta | Ação |
|---|---|---|---|---|
| Release e runtime | Sim: standalone WSGI, unidade versionada e composição Core | Publicação `dcce9ec` descrita no registo de release | Estado atual do CT não revalidado; acesso remoto negado | Confirmar release/unidade por canal autorizado antes de qualquer incremento DEV |
| Identidade, autenticação e sessão | Sim: utilizadores globais, métodos de autenticação, membership, convite/ativação, credenciais locais, Google opcional, revogação por versão de sessão | `CORE2-FOUNDATION.md`, relatório de evolução de identidade e guias standalone | Email verificado/alteração segura do email com recuperação de 72 horas não existe como fluxo completo | Preservar contratos e implementar fluxo dedicado com token de uso único, reautenticação e recuperação controlada |
| Contas e associações | Sim: `core_accounts`, `core_users`, `core_memberships`; store com criação, associação, recuperação e revogação | Interface Core Administration | Administração de contas e memberships existe, mas criação unificada e lifecycle do último administrador ainda carecem de prova completa em todos os caminhos | Cobrir invariantes e expor CRUD seguro de conta/membership com auditoria |
| Permissões de utilizador | Parcial: grants persistentes por conta e, para `servers:view`, por servidor resolvido contra `core_servers`; editor lista capacidades ativas, permite escopos de conta/servidor e revalida ownership no pedido | Semântica deny/entitlements e limite por recurso documentados | Outros tipos de recurso ainda não têm resolver host-owned nem editor específico; a UI standalone com catálogo vazio não instala plugins | Generalizar portas de ownership por tipo através do host; preservar grants atuais e exigir direitos de pacote |
| Direitos/pacotes da conta | Parcial: UI Superadmin cria pacotes, publica versões imutáveis, atribui e altera estado; painel calcula capacidades efetivas por utilizador/conta; associações lógicas a serviços declarados podem ser registadas/suspensas/terminadas | Contrato e precedência em `CORE2-FOUNDATION.md` | Sem entitlements por recurso nem vínculo entre serviço lógico e pacote; não existe decisão efetiva por recurso; estado do banco ativo não foi revalidado | Ligar direitos por recurso e serviços aos pacotes via contratos explícitos, preservando separação entre entitlement e grant individual |
| Recursos | Parcial: ownership de servidor é validado em `core_servers` para grants e leituras específicas; outros recursos passam por adaptadores existentes mas ainda não por uma porta Core genérica | Contratos Core e material de plugins | Não existe catálogo/resolver Core genérico de recursos e lifecycle para todos os tipos | Definir portas host-owned por tipo e evitar ownership fornecido pelo browser |
| Plugin Registry e lifecycle | Sim em laboratório/host: fontes aprovadas, manifesto, permissões, dependências, estado desejado/aplicado, lifecycle de artefacto aprovado | Plugin Contract v1, SDK v1, contratos de pacote/serviço, lifecycle e G63.1 | Catálogo é host-approved e a instalação operacional continua limitada; estado operacional atual não revalidado | Manter allowlist e lifecycle; adicionar contratos declarativos retrocompatíveis sem descoberta/import automático |
| Configuração do Core | Parcial: configuração do processo/standalone e configuração de composição em memória | Separação entre configuração do host e de plugins | Não há store/settings administrativo por âmbito nem página Core → Configurações | Implementar configurações com schema, escopos, validação, CAS e auditoria; separar valores secretos |
| Configuração de plugins | Parcial: `CoreConfig.for_plugin`; manifestos anunciam nomes de configuração | Manifesto descreve `configuration` como lista de chaves | Sem schema tipado, persistência por âmbito, UI declarativa ou API de segredo por plugin | Evoluir manifesto com schema versionado, mantendo listas antigas como compatibilidade v1 |
| Secret Store | Não implementado | Existe apenas `SecretProvider.get_secret(name)` opcional no contrato e valores SMTP no ambiente privado | Sem cifragem comum, referências opacas, scoping de plugin/conta, rotação ou UI de segredo | Criar serviço cifrado e interface de namespace; nunca devolver valores ao browser ou a plugins não autorizados |
| Email transacional Core | Parcial: `CoreTransactionalMailer` envia convites, usa SMTP_SSL e estados sent/failed/uncertain; remetente/endpoint são constantes e password vem do ambiente | Procedimento de SMTP e configuração de ambiente documentados | Sem configuração administrativa geral, credenciais via Secret Store, gestão de remetentes/templates, API comum para todos os casos, outbox genérica e teste explícito de ligação/autenticação | Abstrair transport/config e manter comportamento atual como adaptador compatível; adicionar reserva/idempotência e testes falsos |
| Templates de email | Não implementado como serviço comum | Templates de convite parcialmente gerados no código | Sem layout/locale versionado, editor/preview, catálogo e sanitização central | Criar renderer central seguro (HTML e texto), versões e interface administrativa; conteúdo de plugins opt-in |
| Serviços externos | Parcial: associação lógica de serviço só aceita serviço declarado por plugin ativo e fica `unprovisioned`; nenhuma chamada externa; servidores têm endpoint legado | Contrato separa catálogo Core de adaptadores | Sem endpoint registry tipado com `credential_ref`, validação DNS/SSRF/egress, probes autorizados ou provisionamento | Implementar `ExternalServiceRef` e adapters de rede policy-bound; manter o formulário atual sem efeitos externos |
| Eventos | Parcial: auditoria administrativa e eventos do lifecycle do Plugin Manager persistidos | Lifecycle documenta idempotência/revisão | Sem bus/outbox geral, esquema de eventos versionados, entrega após commit, subscriptions/consumer checkpoints e replay | Implementar transactional outbox/consumer ledger simples, com scoping por plugin/conta e entrega pós-commit |
| API | Parcial: contratos Python e rotas Flask de login/admin/client/plugin | Contratos documentados em Markdown | Sem API REST de domínio versionada consistente nem OpenAPI; rotas administrativas são sobretudo HTML/POST | Definir API `/api/v1` sobre os mesmos serviços de domínio e gerar/documentar OpenAPI sem duplicar autorização |
| Preferências pessoais | Parcial: pins do Dashboard por identidade/contexto e tema/language do shell | Contrato de Dashboard preferences | Sem página de definições pessoais abrangente (perfil, idioma/fuso, notificações, sessões, métodos) | Implementar por identidade autenticada com limites de self-service e CSRF |
| Alteração de email | Parcial: convite e alteração administrativa de email do Superadmin com reautenticação | Migração de identidade documentada | Sem pedido self-service, verificação do novo endereço, alerta antigo e recuperação segura de 72 h | Implementar como workflow stateful, com tokens hash/expiração/consumo atómico, não alterar identidades externas automaticamente |
| Plugin de referência | Parcial: `core2-reference` e exemplo de permissões/lifecycle básicos | Exemplos SDK demonstram instalação e composição | Não cobre configurações em todos os âmbitos, secret refs, serviço externo, template, evento, recurso e confirmação de ação | Evoluir exemplo apenas depois dos contratos e serviços Core existirem; permanecer sintético |
| SQLite/migrations | Parcial: inicializadores aditivos por subsistema; Core Admin schema 3→5 na publicação registada; local auth usa `PRAGMA user_version=1`; plugin-state usa store próprio | Runbook de backup/rollback e reports de migração | Não existe uma única versão global nem confirmação de versões na SQLite atual; stores plugin-state e base principal são separadas | Tratar cada store por versão explícita, idempotente; backup consistente de cada uma e compatibilidade de rollback |
| DEV publicado | Não revalidado nesta execução | Última publicação registada em `dcce9ec` | Serviço, HTTPS autenticado, estado operacional atual desconhecidos devido à recusa de rede | Não declarar estado atual; retomar validação via acesso administrativo aprovado quando disponível |

## Referências de implementação inspecionadas

- `core/administration.py`: `AdministrationStore.initialize_schema()` (schema Core Admin 5), contas, utilizadores, memberships, grants, packages, entitlements, serviços e overrides.
- `core/administration_routes.py`: `/dashboard/admin/core` e mutações Superadmin com autorização Core e CSRF; a UI cobre memberships e o grant fixo `servers:view`.
- `core/client_access.py`: revalidação de identidade/membership e `CoreAuthorizationService` para `core:authenticated` e capacidades registadas.
- `core/contracts.py`: `CoreServices`, `SecretProvider` opcional (somente leitura por nome), `CoreConfig` e `PluginManifest` atual.
- `core/plugins.py`, `core/plugin_registry.py`: registo de rota/policy, manifesto, navegação, permissões e config como lista; não cria grant pelo manifesto.
- `core/plugin_state.py`, `core/plugin_lifecycle.py`: estado desejado/aplicado e histórico idempotente do lifecycle; não são um event bus geral.
- `core/transactional_mail.py`: SMTP Core atual, remetente e host constantes, password de ambiente; sem servidor real contactado nesta auditoria.
- `core/standalone.py`, `core/local_auth.py`: composição standalone, configuração privada do processo e autenticação local; stores de aplicação não equivalem a um único ledger de schema.
- `templates/core_administration.html`: seção de permissões atual fixa a `servers:view`.
- `docs/core/CORE2-FOUNDATION.md`, `CORE2-FOUNDATION-REPORT.md`, `docs/core/releases/atlas-core2-f798af3-to-dcce9ec.md`: contratos e última publicação registada.

## Decisões para a fase de contratos

1. Core é autoridade de identidade, autorização, propriedade, configuração e auditoria; plugin recebe portas scoped e não lê SQLite interna.
2. Capacidades são identificadores namespaced do manifesto; manifestos declaram, nunca concedem. Grants individuais, direitos da conta e ownership do recurso são decisões separadas.
3. Toda operação de recurso resolve ownership no Core/adaptador de domínio e revalida autorização imediatamente antes da escrita externa.
4. Configuração é typed schema versioned com escopos `core`, `plugin`, `account`, `user`; valores secretos são referências opacas, nunca valores de configuração ordinária.
5. A rede é sempre chamada por um adapter host-owned, com endpoint aprovado, allowlist/denylist de destino, timeout/limites e audit; uma URL configurada pelo utilizador não é autorização de rede.
6. Email, eventos e templates são serviços Core opcionais; falha/ausência é explícita, auditável e segura. Maily administra caixas; não configura nem substitui o Core Mail Service. Ticker mantém os seus transportes próprios; esta missão não integra plugins existentes.
7. Eventos duráveis são criados na mesma transação SQLite que a mudança de domínio e só entregues após commit; consumers registam cursor/idempotency por versão de evento.
8. Toda migration é aditiva e versionada por store; nenhuma base operacional foi lida nesta execução e nenhuma migration foi executada.

## Decisão da auditoria

A fundação Core 2.0 está efetivamente publicada segundo o último registo disponível (`dcce9ec`) e há trabalho de identidade posterior documentado. A auditoria **local de código/contratos** está concluída. A auditoria **ao estado atual do CT/SQLite** fica pendente por uma restrição de rede do ambiente de execução. A branch de consolidação não será publicada até essa confirmação e até cada fase passar os testes e a revisão de compatibilidade.
