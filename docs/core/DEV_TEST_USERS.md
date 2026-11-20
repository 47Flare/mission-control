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
6. O utilizador inicia sessão em `/dashboard/login?as=client` com a autenticação local normal. A página de login é partilhada com Superadmin e permite escolher o tipo de acesso. A primeira sessão só pode abrir o formulário de troca de password; a nova password invalida a sessão temporária e exige novo login.
7. Grants são concedidos separadamente pelo ecrã normal de Permissões. Não há capacidades implícitas; utilizadores sintéticos não podem ser gestores de conta nem pertencer a contas normais.
8. Desativar um utilizador ou o provisionamento revoga os grants sintéticos e invalida as sessões. A reativação exige nova password temporária e não repõe grants antigos.

## Definir password de um utilizador sintético ativo

Um Superadmin pode usar a ação **Definir password de teste** na tabela desta página. A operação só é aceite quando o host se declara explicitamente DEV, o provisionamento está ativo, o utilizador é um cliente sintético ativo e existe exatamente uma membership `member` para uma conta sintética ativa. A password tem o comprimento mínimo normal do Core e é armazenada apenas através do hash normal. O Core incrementa `session_version` para invalidar as sessões anteriores e define `must_change_password=0` apenas neste fluxo DEV. A autenticação continua a usar o login normal; não são criadas sessões. A operação regista `dev_test_user.password_reset` sem guardar a password e não altera memberships, grants, pacotes, serviços ou quotas.

O endpoint é protegido por sessão Superadmin, `admin:core`, CSRF e as barreiras DEV acima. Uma identidade real, conta real, utilizador inativo, associação múltipla ou membership diferente de `member` é recusada no backend, mesmo que um pedido HTTP manipule os identificadores.

O login, hash de password, cookies, rate limiting, CSRF, sessão, associação e autorização são os mesmos usados por clientes normais. As contas e utilizadores sintéticos ficam marcados nas tabelas existentes (`core_accounts.is_test`, `core_users.is_test`); `must_change_password` faz parte das credenciais normais. Não existem tabelas paralelas de identidade.

## Migração e rollback

A migration administrativa é aditiva: schema 6 → 7, flags `is_test` por omissão `0`, flag de rotação por omissão `0` e configuração administrativa vazia (logo desligada). No standalone, criar o backup consistente da SQLite, depois executar:

```powershell
/opt/47flare-core-standalone/venv/bin/python -m core.standalone upgrade-client-schema --instance-root /opt/47flare-core-standalone/instance
```

Em rollback de código, manter a base de dados schema 7 e voltar à release compatível mais recente; não restaurar o backup sobre escritas posteriores. A release de rollback tem de aceitar schema 7. A ausência das colunas novas é incompatível com a candidata e requer rollback da aplicação juntamente com o backup, antes de qualquer nova escrita.

## Verificações

Os testes `tests/test_dev_test_users.py` exercitam criação/ativação através da sessão Superadmin com CSRF, login HTTP normal, rotação da password temporária, separação A/B, negação sem grant, grant explícito e revogação, desativação, auditoria sem password e bloqueio quando o host não se declara DEV. Não há ligação a email, MariaDB, SQL Manager ou serviços partilhados.

