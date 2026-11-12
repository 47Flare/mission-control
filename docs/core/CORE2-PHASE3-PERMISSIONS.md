# Core 2.0 — Fase 3: capacidades dinâmicas (incremento local)

Estado: **editor dinâmico por conta implementado e testado localmente; não publicado**.

## Comportamento implementado

- O ecrã Core → Permissões constrói a lista a partir das permissões que o Plugin Manager registou na composição ativa, além da permissão legada `servers:view`.
- `core:authenticated`, capacidades `core:*` e permissões `admin:*` não podem ser concedidas a utilizadores de cliente.
- A rota rejeita concessões fora da composição ativa e repete essa validação durante a transação de escrita. Associação ativa e integridade dos IDs continuam verificadas pelo store.
- As concessões são auditadas e persistidas no store Core existente. Direitos de pacote e overrides continuam a ser limites independentes; a concessão individual não substitui esses direitos.
- A autorização em cada pedido continua a exigir capacidade registada no Plugin Manager, membership ativo, direitos de conta e ausência de deny aplicável. O lifecycle existente revoga grants do plugin ao desativar/remover.

## Limites

- O editor permite agora concessões `servers:view` à conta inteira ou a um servidor concreto. A associação é validada dentro da transação contra `core_servers`, e a autorização volta a confirmar que o servidor ainda pertence à conta pedida. IDs de outros tipos de recurso continuam sem resolver host-owned e são recusados quando pedidos em escopo específico; não aceitar IDs do browser nem uma linha de grant como prova de ownership.
- O standalone Core isolado mantém por desenho o catálogo de plugins vazio; neste modo, só apresenta `servers:view`. A lista de capacidades de plugins só existe numa composição que efetivamente registe os plugins aprovados.
- Esta alteração não altera o CHECK histórico de `core_user_permission_grants`; capacidades de plugins continuam na tabela extensível `core_plugin_permission_grants`.
- Não foi aplicada migration nem validada uma instalação DEV nesta etapa.

## Gestão de pacotes — incremento local

A secção Superadmin **Pacotes** expõe os serviços de domínio já existentes: criar uma definição inicial, publicar uma versão imutável, atribuir um pacote a uma conta e atualizar o estado da atribuição. As capacidades selecionáveis vêm da composição ativa mais `servers:view`; novas definições e versões são verificadas contra esse catálogo. Cada alteração é transacional e auditada. Uma atribuição conserva a versão que lhe foi atribuída quando o pacote evolui. A interface não provisiona recursos nem invoca plugins. O painel **Acessos efetivos por conta** calcula as capacidades atuais para memberships ativos, aplicando pacote, concessão individual e overrides existentes; não substitui a decisão no pedido nem comprova ownership de um recurso concreto.

O teste HTTP sintético confirma CSRF e autorização Superadmin herdados da rota comum, rejeição de capacidades fora do catálogo, criação, atribuição, nova versão sem atualização retroativa da conta, suspensão, remoção imediata do acesso efetivo e eventos de auditoria. A associação de serviços externos e a vista de direitos efetivos por recurso continuam pendentes; não há ainda Resource Registry para provar ownership.

### Escopo por recurso — servidores

O store Core aceita um grant `servers:view` específico apenas se o ID existir em `core_servers` sob a mesma conta; a verificação ocorre na mesma transação da escrita. Cada decisão com `resource_id` específico repete a resolução contra essa tabela, pelo que ID inexistente, servidor de outra conta e grant obsoleto são recusados. A interface Superadmin permite selecionar âmbito de conta ou servidor e revogar exatamente o escopo concedido. Os restantes tipos de recurso são deny-by-default em âmbito específico até existir um resolver de ownership fornecido pelo host; não se infere ownership a partir do prefixo da capacidade.

### Porta host-owned para outros recursos

`CoreServices.resource_context` é uma porta opcional cujo contrato é `ResourceContextResolver(resource_id, resource_type) -> ResourceContext | None`. `ResourceContext` transporta tipo, ID, proprietário e estado ativo, resolvidos pelo host/adaptador confiável. O guard de rotas do Plugin Manager exige esta porta para pedidos de cliente com parâmetro `resource_id`, confirma a correspondência do ID, estado ativo e proprietário igual ao contexto autenticado (e ao contexto de alojamento quando aplicável), e só depois executa a autorização Core. Sem resolver, resultado divergente/inativo, conta diferente ou erro de resolução, a rota falha com 403 antes de chamar a política. O Core não fornece ainda resolvers genéricos para domínios, bases de dados, mailboxes ou serviços; os composition roots têm de injetar adaptadores antes de exporem tais rotas.

O composition root standalone fornece contexto de conta e resolução host-owned para `core_servers`. O próprio `StandaloneClientAccess.authorize()` volta a resolver a propriedade quando recebe um `resource_id`, mesmo quando é chamado fora do guard do Plugin Manager; um contexto fornecido tem de coincidir exatamente com o valor atual. Assim, passar diretamente pelo serviço de autorização não permite forjar proprietário, tipo ou ID. Este adapter standalone só reconhece membership direto; delegações e outros tipos de recurso continuam dependentes dos respetivos resolvers Core.

## Associações lógicas de serviços

A secção **Serviços** só permite selecionar serviços declarados por fontes de plugin presentes na composição e cujo estado atual é `enabled`. A operação volta a validar o par `(plugin_id, service_type)` na escrita transacional e grava o estado `unprovisioned`; não aceita endpoint nem credencial, não importa nem invoca o plugin e não altera o serviço externo. A associação pode ser suspensa ou terminada; estados terminados não podem ser reativados. O histórico é auditado.

O teste sintético usa uma fonte de manifesto falsa, rejeita pares não declarados, confirma persistência sem referência externa, testa suspensão/terminação e verifica a recusa após término. Continua em falta o contrato completo `ExternalServiceRef` com endpoint validado, referência opaca de credencial, política de rede e lifecycle de provisionamento.

## Delegação de capacidades por gestores de conta

Gestores de conta têm uma página própria de acessos no portal do cliente. A conta selecionada vem da sessão Core e nunca de um campo do formulário. O gestor só pode delegar uma capacidade account-wide que já tenha efetivamente, que continue permitida pelos direitos/overrides da conta e apenas a outro membro ativo dessa mesma conta. A revogação só pode atingir concessões registadas por esse gestor. As duas operações revalidam papel, membership, capacidade e estado dentro de `BEGIN IMMEDIATE`, e escrevem auditoria Core. Não há delegação por recurso nesta interface.

Uma concessão efetuada por um gestor mantém `granted_by` como origem. A decisão do destinatário segue a cadeia de concessão: revogar a capacidade do gestor, remover o membership ou retirar-lhe o papel de gestor torna imediatamente ineficazes as delegações descendentes, mesmo que a linha ainda esteja ativa. Ciclos ou cadeia sem concessão raiz falham fechados. O Superadmin continua a ser a única autoridade que altera direitos de pacote, overrides e grants administrativos. Testes sintéticos cobrem conta estrangeira, capacidade ausente, direito de pacote ausente, revogação da delegação e da concessão de origem, demissão do gestor, CSRF e isolamento da página.

## Testes

O teste HTTP sintético adiciona permissões à composição de laboratório e verifica que o editor as apresenta, omite capacidades reservadas, recusa uma capacidade desconhecida, concede uma capacidade válida e revoga-a. Testes existentes continuam a cobrir pacotes, overrides deny, membership, lifecycle e revogação imediata.
