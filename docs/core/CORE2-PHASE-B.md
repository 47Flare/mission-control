# Core 2.0 — Fase B: clientes, pacotes e serviços

Esta fase usa o Core standalone existente. O Core continua a ser a autoridade de identidade, contas, associações, direitos, sessão e autorização. A Fase A permanece como base; nenhuma funcionalidade executa provisionamento de alojamento, email, ficheiros ou servidores.

## Modelo

- Uma operação de criação cria a conta e a associação do responsável como `manager`, reutiliza uma identidade cliente pelo email quando esta já existe, cria ou reutiliza um pacote personalizado, fixa a versão do pacote e associa serviços escolhidos. A operação é uma transação SQLite `BEGIN IMMEDIATE`.
- `core_admin_operations` conserva a chave de idempotência, actor, hash do pedido e resultado não secreto. Um retry com a mesma chave e pedido devolve o resultado inicial. Reutilizar a chave por outro actor ou pedido é recusado. O email é normalizado para procurar identidade existente; o ID global mantém-se independente do email.
- Convites nunca contêm password. O envio opcional do formulário ocorre depois da transação de cliente e reutiliza o fluxo existente de token único, hash armazenado e validade 48 h. Uma falha SMTP não desfaz a conta e não provoca retry de email automático.
- Pacote contém `features` informativas e `capabilities` contratuais distintas. Funcionalidades são apenas selecionáveis quando são Core ou anunciadas por plugins ativos nesta composição. Capacidades do pacote são um teto de autorização, não grants de utilizador. Um plugin indisponível não publica capacidades para atribuição.
- `core_service_catalog` descreve serviços reutilizáveis. `core_account_services` associa uma instância/serviço à conta; `catalog_service_id` é nullable para compatibilidade com registos Fase A. Estados são administrativos, não operações remotas. Desativar um item de catálogo preserva as associações e mostra estado desativado ao cliente. Uma associação nova (pela página, operação unificada ou API) é recusada se o plugin indicado estiver ausente ou desativado.
- Um membro pode pertencer a várias contas. `manager` é o administrador daquela conta e nunca implica Superadmin. A remoção, despromoção ou desativação de uma identidade não pode retirar o último administrador ativo de qualquer conta ativa.
- O Dashboard de cliente lista apenas serviços associados à conta ativa, depois de validar identidade, estado, associação e contexto corrente. Um plugin ausente/desativado é indicado como indisponível. A página não expõe ações de serviço.
- `deny` explícito continua a prevalecer. `allow` não cria grant. Acesso efetivo a uma capacidade exige conta ativa, membership ativa, grant individual, plugin disponível quando aplicável e entitlement ativo quando a conta está no modelo de pacotes.

## Páginas Dashboard

- `/dashboard/admin/core/customers`: formulário único de cliente, responsável, pacote existente ou personalizado, funcionalidades, permissões contratuais, serviços existentes ou um serviço novo, e opção de envio de convite.
- `/dashboard/admin/core/packages`: catálogo, criação, edição/versionamento, duplicação, desativação, associação e estado das atribuições.
- `/dashboard/admin/core/services`: catálogo, metadata, associação a contas, estado e remoção de associações.
- `/dashboard/admin/core/permissions`: grants individuais; overrides por conta permanecem auditados e não substituem grants.
- `/dashboard/client/services`: serviços associados à conta selecionada; sem serviços, apresenta estado vazio.

O Dashboard global e a dock permanecem no mesmo shell. A ferramenta “Clientes e contas” encaminha para a nova operação. As páginas novas carregam as preferências existentes do Mission Control para tema e idioma PT/EN, sem criar uma segunda chave de preferências.

## Contrato HTTP versionado

Prefixo: `/api/v1/core`. Todos os endpoints exigem identidade Core Superadmin atual e autorização `admin:core`. Métodos de escrita exigem o token de sessão CSRF em `X-CSRF-Token` (ou o token de formulário configurado pelo Core). JSON não ignora sessão, CSRF ou autorização.

| Método e caminho | Operação |
|---|---|
| `GET /accounts` | contas, memberships, atribuições de pacote e serviços associados |
| `GET /packages` | catálogo e definições da última versão |
| `POST /packages` | cria pacote com `name`, `description`, `features[]`, `capabilities[]` |
| `PATCH /packages/{id}` | edita metadata e cria uma nova versão se a definição funcional/contratual mudar |
| `POST /packages/{id}/duplicate` | duplica a última definição numa versão 1 independente |
| `POST /packages/{id}/deactivate` | desativa e suspende atribuições ativas sem apagar histórico |
| `POST /accounts/{id}/packages` | atribui pacote na versão mais recente |
| `PATCH /account-packages/{id}` | ativa, suspende ou termina atribuição |
| `GET /services` | catálogo e associações |
| `POST /services` / `PATCH /services/{id}` | regista ou edita catálogo; `POST` aceita `name`, `service_type`, `plugin_id?`, `service_key?` e `description?` |
| `POST /accounts/{id}/services` | associa serviço do catálogo sem provisionar |
| `PATCH /account-services/{id}` / `DELETE /account-services/{id}` | atualiza ou remove uma associação |
| `GET /accounts/{id}/memberships` | associações da conta |
| `POST /accounts/{id}/memberships` | associa utilizador existente como membro/administrador |
| `PATCH /accounts/{id}/memberships/{user_id}` / `DELETE ...` | muda papel/remove, com proteção do último administrador ativo |
| `GET /accounts/{id}/permissions` | grants e overrides da conta |
| `POST /accounts/{id}/permissions` | `action=grant|revoke|override`; só capacidade publicada pela composição |
| `POST /customers` | operação atómica; enviar `Idempotency-Key` e o mesmo conteúdo do formulário de cliente |

Exemplo de pedido `POST /customers` (credenciais omitidas):

```json
{
  "account_name": "Empresa Exemplo",
  "display_name": "Responsável Exemplo",
  "email": "responsavel@example.test",
  "package_id": "",
  "custom_package_name": "Pacote Exemplo",
  "features": ["core.client_services"],
  "capabilities": ["servers:view"],
  "service_ids": [],
  "new_service": null
}
```

`package_id` seleciona um pacote existente; nesse caso `custom_package_name`, `features` e `capabilities` não definem uma substituição. Convites são uma ação explícita do formulário e não são enviados automaticamente pelo endpoint JSON.

Quando `POST /services` inclui `service_key`, o pedido tem de indicar `plugin_id` de um plugin ativo e host-approved, e a chave tem de constar de `manifest.services` desse mesmo plugin. O Core recusa chaves de outro plugin e o catálogo impõe unicidade global; `PATCH` não pode alterar a chave declarada nem transferir a sua propriedade. O serviço de catálogo só fica associado a uma conta através de `POST /accounts/{id}/services`; essa associação é explícita, auditada e não provisiona recursos. `core.service_entitlements` resolve apenas a associação ativa cujo `plugin_id` e `service_key` correspondam ao plugin consumidor.

## Migração e reversão

Schema 5 → 6 é aditivo: catálogo reutilizável de serviços, coluna nullable `catalog_service_id`, índice único parcial por associação e registo de idempotência. Nenhum cliente, pacote, serviço, grant ou convite é sintetizado pela migration. A release de rollback compatível tem o commit `a7af3351622358548e42b95dbb30737a4f302382` (branch local `feature/atlas-core2-phase-b-rollback`) e aceita schema 6; foi testada a inicialização e uma escrita de serviço legado sobre esse schema. A release antiga `atlas-core2-rollback-9a8da71-compatible` não aceita v6 e não deve ser usada após esta migration. Restaurar a SQLite anterior só antes de novas escritas ou depois de reconciliação.

Para publicar no DEV: a unidade é `47flare-core-standalone.service`, o processo usa `/opt/47flare-core-standalone/venv/bin/gunicorn`, a instância efetiva é `/opt/47flare-core-standalone/instance` (WSGI usa esse default, sem override na variável de ambiente), e a SQLite é `standalone.sqlite3`; `plugin-state.sqlite` fica na mesma raiz. Confirmar `systemd show/cat`, processo, `WorkingDirectory`, bind/listener; criar SQLite Online Backup API dos dois DBs, hash SHA-256 e integrity check; preservar as releases; parar apenas o standalone; aplicar `python -m core.standalone upgrade-client-schema --instance-root /opt/47flare-core-standalone/instance`; alterar um drop-in próprio para o `WorkingDirectory` candidato; daemon-reload e reiniciar o standalone. Validar HTTPS, sessão autenticada, operações administrativas e preservação de identidade/convites. Para rollback, apontar o mesmo drop-in para a release criada do commit `a7af3351622358548e42b95dbb30737a4f302382` e reiniciar apenas a unidade. Não repor backup sobre novas escritas.

## Testes e limitações

A suite geral na branch Fase B executou 1071 testes (17 ignorados); só falhou `test_every_observed_route_delta_has_an_explicit_g47_class` por duas rotas `/dashboard/brand.svg` e `/dashboard/superadmin-autofill-guard.js` sem classificação. A mesma falha foi reproduzida na branch base Fase A.

`tests/test_core2_phase_b.py` cobre operação completa e idempotente, retry concorrente, identidade reutilizada/multi-account, pacote e serviço personalizado, rollback transacional por capacidade indisponível, convite sintético, proteção do último administrador, CSRF/autenticação das páginas e API, e isolamento da lista do cliente. Os testes usam email `.test`, password sintética, mailer falso e SQLite temporária.

O Core não realiza faturação, quotas, provisionamento, nem operações de plugin. O catálogo não inventa serviços para contas preexistentes. Serviços de plugins só podem ser selecionados como ativos quando um plugin host-approved está ativo na composição atual. As APIs têm versão v1 inicial e contratos escritos aqui; ainda não são uma API pública ou OAuth client API.
