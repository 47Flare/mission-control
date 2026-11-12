# Core 2.0 — Fase 3: capacidades dinâmicas (incremento local)

Estado: **editor dinâmico por conta implementado e testado localmente; não publicado**.

## Invariante de administração de contas (schema Core Admin v7)

Cada conta tem estado administrativo explícito `setup`, `active` ou `recovery`. A migration aditiva v7 classifica contas antigas como `active` apenas se encontrar um membership de gestor cliente ativo; as restantes ficam em `recovery`. Contas novas sem gestor ficam em `setup`. Os contextos e a autorização dos clientes só incluem contas cujo estado administrativo é `active`, além dos estados normais de utilizador/conta. Assim, grants antigos não tornam uma conta sem gestor utilizável.

O Superadmin pode criar uma conta em setup para conclusão posterior ou criar conta e associar um utilizador cliente ativo como gestor na mesma transação. Associar um gestor pendente mantém o setup; a ativação do utilizador promove a conta atomicamente e audita `account.admin_ready`. Associar um gestor ativo a uma conta em setup/recovery também promove o estado. A remoção de um gestor ativo ou desativação do utilizador é recusada se retirar o último gestor ativo de uma conta ativa; as decisões usam `BEGIN IMMEDIATE`, pelo que operações concorrentes não podem remover ambos. Para recuperar uma conta antiga sem gestor, o Superadmin associa um gestor ativo ou conclui a ativação de um gestor pendente. Nenhuma operação do cliente altera este estado.

O estado administrativo não substitui `core_accounts.status`: a conta precisa dos dois estados ativos para estar disponível. A alteração de schema é local e foi testada apenas com SQLite sintética; não foi migrada nem validada no DEV.

Na tabela de associações, o Superadmin pode agora alterar diretamente o papel entre `member` e `manager`. A operação atualiza a linha existente numa transação, regista `membership.role_changed` e não remove/recria a associação nem os grants. Rebaixar o último gestor ativo de conta ativa é recusado; promover um utilizador ativo pode satisfazer o estado de setup/recovery. A rota usa a autorização Superadmin existente e CSRF.

## Comportamento implementado

- O ecrã Core → Permissões constrói a lista a partir das permissões que o Plugin Manager registou na composição ativa, além da permissão legada `servers:view`.
- `core:authenticated`, capacidades `core:*` e permissões `admin:*` não podem ser concedidas a utilizadores de cliente.
- A rota rejeita concessões fora da composição ativa e repete essa validação durante a transação de escrita. Associação ativa e integridade dos IDs continuam verificadas pelo store.
- As concessões são auditadas e persistidas no store Core existente. Direitos de conta, grants individuais e ownership continuam separados; uma exceção `allow` altera apenas o direito da conta e nunca concede grant individual.
- A autorização em cada pedido continua a exigir capacidade registada no Plugin Manager, membership ativo, direitos de conta e ausência de deny aplicável. O lifecycle existente revoga grants do plugin ao desativar/remover.

## Limites

- O editor permite grants globais e tipados. `servers` é resolvido contra `core_servers`; `services` contra `core_account_services`, excluindo estados suspensos/terminados. Outros tipos exigem resolvedor host-owned injetado pela composição. Ownership é revalidado na decisão, e IDs ou grants do browser nunca provam propriedade.
- O standalone Core isolado mantém por desenho o catálogo de plugins vazio; neste modo, só apresenta `servers:view`. A lista de capacidades de plugins só existe numa composição que efetivamente registe os plugins aprovados.
- Esta alteração não altera o CHECK histórico de `core_user_permission_grants`; capacidades de plugins continuam na tabela extensível `core_plugin_permission_grants`.
- Não foi aplicada migration nem validada uma instalação DEV nesta etapa.

## Gestão de pacotes — incremento local

A secção Superadmin **Pacotes** permite criar definições, publicar versões imutáveis, atribuir pacotes e atualizar o estado da atribuição. Cada versão pode declarar direitos por capacidade e tipo de recurso; a interface lista apenas `*`, `servers`, `services` e tipos com resolver host-owned registado. A chamada histórica que envia apenas `capability` continua a criar direitos globais. Cada alteração é transacional e auditada. Uma atribuição conserva a versão atribuída quando o pacote evolui. A secção **Direitos e exceções da conta** mostra direitos base e efetivos por tipo e permite exceções administrativas `allow`/`deny`, com motivo, CSRF e auditoria. `deny` prevalece; `allow` levanta o limite do pacote apenas para a conta e continua a exigir grant individual. Limpar a exceção volta a aplicar o pacote. Sem pacote, mantém-se a compatibilidade histórica em que o pacote não limita grants explícitos. A interface não provisiona recursos nem invoca plugins. O painel **Acessos efetivos por conta** calcula capacidades permitidas para memberships ativos; não substitui a decisão no pedido nem comprova ownership de um recurso concreto.

Os testes HTTP sintéticos confirmam CSRF, autorização Superadmin, exceções allow/deny/clear, rejeição de capacidades/tipos fora do catálogo, criação de pacotes com âmbito tipado, atribuição, versões imutáveis, suspensão, direitos por tipo, isolamento de ownership e auditoria. A origem de direitos baseada em serviços associados e o catálogo geral de recursos continuam pendentes; não há integração operacional nem provisionamento externo.

### Escopo por recurso — resolvers Core e host

O store Core valida tipo e ID na transação de concessão e resolve novamente na autorização. `servers` usa `core_servers`; `services` usa `core_account_services` apenas em estados utilizáveis. Outros tipos precisam de um resolver host-owned que devolva `ResourceContext` coerente. A interface Superadmin lista tipos resolvíveis e revoga exatamente o escopo concedido.

### Porta host-owned para outros recursos

`CoreServices.resource_context` é uma porta opcional cujo contrato é `ResourceContextResolver(resource_id, resource_type) -> ResourceContext | None`. `ResourceContext` transporta tipo, ID, proprietário e estado ativo, resolvidos pelo host/adaptador confiável. O guard de rotas do Plugin Manager exige esta porta para pedidos de cliente com parâmetro `resource_id`, confirma a correspondência do ID, estado ativo e proprietário igual ao contexto autenticado (e ao contexto de alojamento quando aplicável), e só depois executa a autorização Core. Sem resolver, resultado divergente/inativo, conta diferente ou erro de resolução, a rota falha com 403 antes de chamar a política. O Core não fornece ainda resolvers genéricos para domínios, bases de dados, mailboxes ou serviços; os composition roots têm de injetar adaptadores antes de exporem tais rotas.

O composition root standalone fornece contexto de conta e resolução host-owned para `core_servers`. O próprio `StandaloneClientAccess.authorize()` volta a resolver a propriedade quando recebe um `resource_id`, mesmo quando é chamado fora do guard do Plugin Manager; um contexto fornecido tem de coincidir exatamente com o valor atual. Assim, passar diretamente pelo serviço de autorização não permite forjar proprietário, tipo ou ID. Este adapter standalone só reconhece membership direto; delegações e outros tipos de recurso continuam dependentes dos respetivos resolvers Core.

## Associações lógicas de serviços

A secção **Serviços** só permite selecionar serviços declarados por fontes de plugin presentes na composição e cujo estado atual é `enabled`. A operação volta a validar o par `(plugin_id, service_type)` na escrita transacional e grava o estado `unprovisioned`; não aceita endpoint nem credencial, não importa nem invoca o plugin e não altera o serviço externo. A associação pode ser suspensa ou terminada; estados terminados não podem ser reativados. O histórico é auditado. Um manifesto pode declarar os direitos de conta fornecidos pelo seu tipo de serviço; o Core só os considera quando existe associação utilizável e o adaptador host confirma que o plugin continua ativo. Estes direitos não substituem o grant individual. Sem adaptador, associação ou declaração válida, nenhum direito de serviço é inferido.

O contrato do adaptador é `ServiceEntitlementResolver(plugin_id, service_type) -> Sequence[(capability, resource_type)]`, injetado no `AdministrationStore`/`create_local_auth_components`. Deve ser uma consulta local, pura e síncrona ao manifesto aprovado e ao estado atual do Plugin Manager; não pode provisionar serviços nem fazer I/O de rede. `PluginRegistry.service_entitlements(...)` fornece a projeção que devolve declarações apenas para plugins em estado `enabled`. A associação da conta e o seu estado são sempre verificados pelo Core na mesma consulta de autorização.

Os testes sintéticos usam uma fonte de manifesto falsa, rejeitam pares não declarados, confirmam persistência sem referência externa, calculam direitos de serviço declarados e revogam-nos quando o plugin desativa ou a associação termina. Continua em falta o contrato completo `ExternalServiceRef` com endpoint validado, referência opaca de credencial, política de rede e lifecycle de provisionamento.

## Delegação de capacidades por gestores de conta

Gestores de conta têm uma página própria de acessos no portal do cliente. A conta selecionada vem da sessão Core e nunca de um campo do formulário. O gestor só pode delegar uma capacidade account-wide que já tenha efetivamente, que continue permitida pelos direitos/overrides da conta e apenas a outro membro ativo dessa mesma conta. A revogação só pode atingir concessões registadas por esse gestor. As duas operações revalidam papel, membership, capacidade e estado dentro de `BEGIN IMMEDIATE`, e escrevem auditoria Core. Não há delegação por recurso nesta interface.

Uma concessão efetuada por um gestor mantém `granted_by` como origem. A decisão do destinatário segue a cadeia de concessão: revogar a capacidade do gestor, remover o membership ou retirar-lhe o papel de gestor torna imediatamente ineficazes as delegações descendentes, mesmo que a linha ainda esteja ativa. Ciclos ou cadeia sem concessão raiz falham fechados. O Superadmin continua a ser a única autoridade que altera direitos de pacote, overrides e grants administrativos. Testes sintéticos cobrem conta estrangeira, capacidade ausente, direito de pacote ausente, revogação da delegação e da concessão de origem, demissão do gestor, CSRF e isolamento da página.

## Testes

O teste HTTP sintético adiciona permissões à composição de laboratório e verifica que o editor as apresenta, omite capacidades reservadas, recusa uma capacidade desconhecida, concede uma capacidade válida e revoga-a. Testes existentes continuam a cobrir pacotes, overrides deny, membership, lifecycle e revogação imediata.
