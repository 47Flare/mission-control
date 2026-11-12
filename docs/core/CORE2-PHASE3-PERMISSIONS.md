# Core 2.0 — Fase 3: capacidades dinâmicas (incremento local)

Estado: **editor dinâmico por conta implementado e testado localmente; não publicado**.

## Comportamento implementado

- O ecrã Core → Permissões constrói a lista a partir das permissões que o Plugin Manager registou na composição ativa, além da permissão legada `servers:view`.
- `core:authenticated`, capacidades `core:*` e permissões `admin:*` não podem ser concedidas a utilizadores de cliente.
- A rota rejeita concessões fora da composição ativa e repete essa validação durante a transação de escrita. Associação ativa e integridade dos IDs continuam verificadas pelo store.
- As concessões são auditadas e persistidas no store Core existente. Direitos de pacote e overrides continuam a ser limites independentes; a concessão individual não substitui esses direitos.
- A autorização em cada pedido continua a exigir capacidade registada no Plugin Manager, membership ativo, direitos de conta e ausência de deny aplicável. O lifecycle existente revoga grants do plugin ao desativar/remover.

## Limites

- O editor concede atualmente o âmbito da conta (`resource_id='*'`). Embora o modelo e o serviço aceitem referências de recurso, não existe ainda um Resource Registry genérico que prove ownership para listar e autorizar seletores concretos. Não aceitar IDs de recursos do browser como substituto desse contrato.
- O standalone Core isolado mantém por desenho o catálogo de plugins vazio; neste modo, só apresenta `servers:view`. A lista de capacidades de plugins só existe numa composição que efetivamente registe os plugins aprovados.
- Esta alteração não altera o CHECK histórico de `core_user_permission_grants`; capacidades de plugins continuam na tabela extensível `core_plugin_permission_grants`.
- Não foi aplicada migration nem validada uma instalação DEV nesta etapa.

## Gestão de pacotes — incremento local

A secção Superadmin **Pacotes** expõe os serviços de domínio já existentes: criar uma definição inicial, publicar uma versão imutável, atribuir um pacote a uma conta e atualizar o estado da atribuição. As capacidades selecionáveis vêm da composição ativa mais `servers:view`; novas definições e versões são verificadas contra esse catálogo. Cada alteração é transacional e auditada. Uma atribuição conserva a versão que lhe foi atribuída quando o pacote evolui. A interface não provisiona recursos nem invoca plugins. O painel **Acessos efetivos por conta** calcula as capacidades atuais para memberships ativos, aplicando pacote, concessão individual e overrides existentes; não substitui a decisão no pedido nem comprova ownership de um recurso concreto.

O teste HTTP sintético confirma CSRF e autorização Superadmin herdados da rota comum, rejeição de capacidades fora do catálogo, criação, atribuição, nova versão sem atualização retroativa da conta, suspensão, remoção imediata do acesso efetivo e eventos de auditoria. A associação de serviços externos e a vista de direitos efetivos por recurso continuam pendentes; não há ainda Resource Registry para provar ownership.

## Associações lógicas de serviços

A secção **Serviços** só permite selecionar serviços declarados por fontes de plugin presentes na composição e cujo estado atual é `enabled`. A operação volta a validar o par `(plugin_id, service_type)` na escrita transacional e grava o estado `unprovisioned`; não aceita endpoint nem credencial, não importa nem invoca o plugin e não altera o serviço externo. A associação pode ser suspensa ou terminada; estados terminados não podem ser reativados. O histórico é auditado.

O teste sintético usa uma fonte de manifesto falsa, rejeita pares não declarados, confirma persistência sem referência externa, testa suspensão/terminação e verifica a recusa após término. Continua em falta o contrato completo `ExternalServiceRef` com endpoint validado, referência opaca de credencial, política de rede e lifecycle de provisionamento.

## Testes

O teste HTTP sintético adiciona permissões à composição de laboratório e verifica que o editor as apresenta, omite capacidades reservadas, recusa uma capacidade desconhecida, concede uma capacidade válida e revoga-a. Testes existentes continuam a cobrir pacotes, overrides deny, membership, lifecycle e revogação imediata.
