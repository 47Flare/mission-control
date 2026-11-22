# Identidades de teste DEV no Core

Esta função permite ao Superadmin criar ou ativar identidades sintéticas na autenticação normal do Atlas, sem convite por email. Não cria cookies de sessão, não atribui grants e não constitui um segundo sistema de identidade.

## Barreira do host e ativação

O host só compõe a área se ambas as condições operacionais estiverem definidas:

- `CORE_ENVIRONMENT=development`
- `CORE_COMMERCIAL_PRODUCTION=0`

Qualquer valor ausente, diferente ou malformado mantém a capacidade indisponível. A aplicação comercial deve omitir a declaração DEV e não pode substituir a primeira condição. `FLAREBO_LAB` e `CORE_LAB_AUTH_ENABLED` não são consultados pelo runtime.

Mesmo com a barreira do host satisfeita, o provisionamento fica desligado por omissão. Um Superadmin autenticado com `admin:core` ativa-o explicitamente em **Administração do Core → Utilizadores de teste DEV**. A opção é guardada em `core_admin_settings`, com CSRF e auditoria.

## Fluxo administrativo

1. Criar duas contas de demonstração pelo fluxo normal ou identificar contas existentes sem membros ativos.
2. Ligar explicitamente o provisionamento DEV.
3. Marcar as contas como sintéticas. O Core recusa a marcação se existir membro ativo, credencial, método de autenticação, grant ativo ou entrega de convite.
4. Selecionar uma identidade pendente já associada exclusivamente à conta sintética, preservando o seu ID permanente; ou criar uma identidade nova diretamente nessa conta.
5. Introduzir uma password temporária de pelo menos 14 caracteres e confirmar. A password é submetida diretamente ao hash do Core e não aparece na auditoria, nas mensagens de sucesso ou no estado da página.
6. O utilizador inicia sessão em `/dashboard/login?as=client` com a autenticação local normal. O endereço antigo `/dashboard/client/login` apenas redireciona para esta página comum; a primeira sessão só pode abrir o formulário de troca de password, que invalida a sessão temporária e exige novo login.
7. Grants são concedidos separadamente pelo ecrã normal de Permissões. Não há capacidades implícitas; utilizadores sintéticos não podem ser gestores de conta nem pertencer a contas normais.
8. Desativar um utilizador ou o provisionamento revoga os grants sintéticos e invalida as sessões. A reativação exige nova password temporária e não repõe grants antigos.

## Definir password de um utilizador sintético ativo

Um Superadmin pode usar a ação **Definir password de teste** na tabela desta página. A operação só é aceite quando o host se declara explicitamente DEV, o provisionamento está ativo, o utilizador é um cliente sintético ativo e existe exatamente uma membership `member` para uma conta sintética ativa. A password tem o comprimento mínimo normal do Core e é armazenada apenas através do hash normal. O Core incrementa `session_version` para invalidar as sessões anteriores e define `must_change_password=0` apenas neste fluxo DEV. A autenticação continua a usar o login normal; não são criadas sessões. A operação regista `dev_test_user.password_reset` sem guardar a password e não altera memberships, grants, pacotes, serviços ou quotas.

O endpoint é protegido por sessão Superadmin, `admin:core`, CSRF e as barreiras DEV acima. Uma identidade real, conta real, utilizador inativo, associação múltipla ou membership diferente de `member` é recusada no backend, mesmo que um pedido HTTP manipule os identificadores.

O login, hash de password, cookies, rate limiting, CSRF, sessão, associação e autorização são os mesmos usados por clientes normais. As contas e utilizadores sintéticos ficam marcados nas tabelas existentes (`core_accounts.is_test`, `core_users.is_test`); `must_change_password` faz parte das credenciais normais. Não existem tabelas paralelas de identidade.

## Automação de agentes DEV

O Core pode compor uma API de máquina restrita para jornadas E2E, sem usar uma sessão Superadmin nem criar sessões de clientes. A API está em `/internal/dev/test-automation/v1` e só é composta quando **todas** as condições seguintes são verdadeiras:

- `CORE_ENVIRONMENT=development` e `CORE_COMMERCIAL_PRODUCTION=0`;
- `CORE_DEV_TEST_AUTOMATION_ENABLED=1`;
- `CORE_DEV_TEST_AUTOMATION_CREDENTIALS_FILE` aponta para um ficheiro host-owned regular, não symlink, propriedade do UID do serviço e modo POSIX sem permissões group/other;
- o Superadmin já ativou **Utilizadores de teste DEV** no armazenamento administrativo.

Se uma condição falhar, as rotas não são registadas ou respondem fail-closed. A política host-owned contém apenas SHA-256 de tokens de máquina aleatórios e scopes/policies explicitamente delimitados; o token bruto fica no secret store privado do agente. Cada pedido lê novamente a política, por isso remover o agente ou trocar o hash revoga-o no pedido seguinte. A política pode limitar `service_keys`, `capabilities` (apenas permissões plugin instaladas/aprovadas, nunca `admin:*` ou `core:*`) e `package_ids`. Alterar a configuração host-owned exige o restart normal da aplicação.

Scopes disponíveis: `dev_test:accounts`, `dev_test:identities`, `dev_test:access`. A API usa apenas `Authorization: Bearer` por HTTPS, não aceita credenciais em query/cookies, exige JSON estrito e não depende da autenticação por cookie. Não relaxa CSRF nas rotas de browser: o cliente E2E obtém CSRF e autentica por GET/POST no formulário normal `/dashboard/client/login`, mantendo cookies do servidor em memória. Não existe emissão de sessão via API.

Operações: listar/criar contas sintéticas; consultar catálogo ativo não sensível; provisionar/resetar/desativar identidades sintéticas; associar packages e serviços explicitamente allowlisted; conceder/revogar capacidades explicitamente permitidas. O backend volta a verificar estado e marca `is_test`, conta ativa, membership exclusiva `member`, catálogo/manifesto e limites por agente antes de cada mutação. As funções existentes de `AdministrationStore` continuam a produzir auditoria; a camada da API também audita resultado do agente sem guardar body, password, bearer ou identificadores arbitrários. Responses são `no-store`. Falhas de autenticação são genéricas.

A criação da identidade chama o provisionamento normal e, em seguida, o reset DEV normal para retirar `must_change_password`, sem gerar cookie. São registadas ambas as operações; o login subsequente continua a verificar hash, rate limit, CSRF e associação pelas rotas normais. Um reset incrementa a versão da sessão e revoga cookies anteriores. A autorização de máquina não é uma identidade Superadmin e não pode chamar operações administrativas gerais.

Rotação: atualizar o SHA-256 no ficheiro host e o segredo no vault do agente; a policy é relida em cada pedido, pelo que o token antigo é recusado imediatamente após substituição atómica. Revogação: remover a entrada do agente (ou desligar `CORE_DEV_TEST_AUTOMATION_ENABLED`); a policy nova é lida no pedido seguinte. O endpoint permanece inacessível quando a instância se declara comercial, mesmo que as variáveis de ativação tenham sido copiadas por engano.

Uma policy pode usar `package_ids: ["*"]` para autorizar qualquer package **ativo** apenas em contas sintéticas. É uma concessão deliberada do operador host e não permite associar packages a contas normais; use IDs concretos quando a jornada não precisar de todos.

Cliente standard-library para a automação: `dev/dev_test_agent_client.py`. Usar `DevTestAutomationClient` para operações tipadas e `authenticate_client(base_url, email, password)` para efetuar o login real. O objeto de sessão mantém `CookieJar` apenas em memória, obtido pela resposta normal do servidor, nunca cria nem injeta cookies. Não imprimir/repr de objetos que contenham credenciais e não guardar cookies em disco. A suite `tests/test_dev_test_automation.py` demonstra criação de A/B, login normal, seleção de conta recusada, pacote/serviço/grant, revogação, rotação, auditoria sem passwords e recusa em configuração comercial.

Configuração de exemplo (guardar fora do Git, modo `0600`, ownership do serviço):

```json
{
  "format": "47flare-dev-test-agent-v1",
  "agents": [{
    "id": "codex-e2e",
    "token_sha256": "<SHA-256 do token aleatório, nunca o token bruto>",
    "scopes": ["dev_test:accounts", "dev_test:identities", "dev_test:access"],
    "service_keys": ["sql-manager.sql"],
    "capabilities": ["sql-manager:view", "sql-manager:manage", "sql-manager:delete"],
    "package_ids": ["<ID de package autorizado para laboratório>"]
  }]
}
```

Não incluir token bruto, password, sessão, credenciais SQL ou chave TLS neste ficheiro nem em Git. Antes de ampliar uma policy, confirmar os serviços/packages sintéticos existentes e limitar as permissões às necessárias para a jornada. A publicação de configuração/segredo no host é uma etapa separada do commit e exige backup privado do ficheiro e rollback.

## Migração e rollback

A migration administrativa é aditiva: schema 6 → 7, flags `is_test` por omissão `0`, flag de rotação por omissão `0` e configuração administrativa vazia (logo desligada). No standalone, criar o backup consistente da SQLite, depois executar:

```powershell
/opt/47flare-core-standalone/venv/bin/python -m core.standalone upgrade-client-schema --instance-root /opt/47flare-core-standalone/instance
```

Em rollback de código, manter a base de dados schema 7 e voltar à release compatível mais recente; não restaurar o backup sobre escritas posteriores. A release de rollback tem de aceitar schema 7. A ausência das colunas novas é incompatível com a candidata e requer rollback da aplicação juntamente com o backup, antes de qualquer nova escrita.

## Verificações

Os testes `tests/test_dev_test_users.py` exercitam criação/ativação através da sessão Superadmin com CSRF, login HTTP normal, rotação da password temporária, separação A/B, negação sem grant, grant explícito e revogação, desativação, auditoria sem password e bloqueio quando o host não se declara DEV. Não há ligação a email, MariaDB, SQL Manager ou serviços partilhados.


Validação E2E da API de automação, do encaminhamento Caddy e da jornada SQL Manager/phpMyAdmin no DEV: [`atlas-dev-test-automation-e2e-20261122.md`](../deployments/atlas-dev-test-automation-e2e-20261122.md).
