# Atlas DEV — login comum para clientes e Superadmin

Data: 2026-11-20 19:04 UTC  
Branch: `fix/atlas-unified-login-current`  
Commit do código publicado: `76925accfb7a63407ec598ff0206e6399bcb3e25`  
Release CT 47000: `atlas-unified-login-76925ac`  
Release anterior preservada: `atlas-sql-signon-9143116`

## Alteração

O formulário local de login do Core passou a autenticar clientes e Superadmin em `POST /dashboard/login`, com escolha explícita do perfil. O Superadmin continua a usar o seu username; os clientes usam email. O formulário conserva CSRF, rate limiting, hashing, validação de membership e criação normal de sessão.

`GET /dashboard/client/login` redireciona para `/dashboard/login?as=client`. A página cliente autónoma deixou de ser apresentada. A ligação Google também usa o endpoint comum, com o perfil selecionado. Não foram alterados identidades, passwords, memberships, grants, dados, Core Gateway ou configuração Edge.

## Publicação e recuperação

- Release anterior confirmada antes da atualização: `/opt/47flare-core-standalone/releases/atlas-sql-signon-9143116`.
- Artefacto standalone: `atlas-unified-login-76925ac.tar`; SHA-256 `0a31528de35678a29de7f95fd42a00e488807bb79df12ec7faadaedc7fb6f634`.
- Release anterior mantida como rollback: `/opt/47flare-core-standalone/current-rollback-atlas-unified-login-76925ac` → `atlas-sql-signon-9143116`.
- Backup privado pré-publicação: `/opt/47flare-core-standalone/private-backups/atlas-unified-login-76925ac-pre-20261120T190350Z`, permissões privadas. Foram copiados pela SQLite Online Backup API os sete ficheiros SQLite operacionais; todos passaram `integrity_check=ok` e `foreign_key_check` com zero violações. Configuração da instância e unidade/drop-ins também foram preservados. Nenhuma migration foi executada.
- Para rollback de código, apontar atomicamente `/opt/47flare-core-standalone/current` para `/opt/47flare-core-standalone/current-rollback-atlas-unified-login-76925ac` e reiniciar apenas `47flare-core-standalone.service`. Manter a SQLite atual; não restaurar o backup sem necessidade de dados demonstrada.

Hashes SHA-256 dos ficheiros privados do backup:

| Ficheiro | SHA-256 |
|---|---|
| `application-gateway.sqlite3.backup` | `5cc40adaaed00b379a13559787203da6cb9efd30ffa7976c3fa650b041b8dbf9` |
| `plugin-config.sqlite3.backup` | `0f6b771cfba89ac03c20f2de7041999f646a955e5ba73d1406c4bf68707ee3fd` |
| `plugin-events.sqlite3.backup` | `3bb85b476fcd91e8c825e61f3c2e34c5669a3c495791196a8367c55a8d9b2977` |
| `plugin-scheduler.sqlite3.backup` | `27f6aa640915376ac19401e7d14e522cc06e9b5acb86623de4d86f8f4f369038` |
| `plugin-state.sqlite.backup` | `8c1546ab8701b6dcbf319d6582b8be7bfc73914239cf01395cdc1b4ae323b339` |
| `resource-registry.sqlite3.backup` | `aa0cf8071d08d293ffaec7c591e4740c6519984cfd21b2ed54ce61362e7da2f4` |
| `standalone.sqlite3.backup` | `88ff75597ca1e542c045067c6a2fb1f51c84f166ca43aedb8a146bffa7e56939` |
| `core-systemd.tar.gz` | `c0178eb8d68f3843d5bd23c8865defecaecb3c96643d308fc7b8e19ac633888a` |
| `instance-config-private.tar.gz` | `4fdb785f69ff410bcd940f698588fe9eb0f6c2e8bef8f250070f98b88dcef74d` |

## Validação

- 100 testes focados passaram: 66 casos de autenticação, OAuth, utilizadores DEV e administração; 34 casos de contexto e jornadas cliente.
- Após promoção, o serviço standalone reiniciou e Gunicorn passou a escutar em `192.168.1.100:18770`.
- HTTPS real: `/core/health` 200; `/dashboard/login`, `/dashboard/login?as=client` e `/dashboard/login?as=superadmin` 200.
- `/dashboard/login` seleciona Cliente por omissão e mostra o seletor de perfil; `?as=superadmin` seleciona Superadmin. Ambos os formulários submetem para `/dashboard/login`.
- `/dashboard/client/login` responde 303 para `/dashboard/login?as=client`.
- Não foi submetida uma autenticação real durante esta publicação. A identidade SQL-LAB-A foi confirmada, em consulta read-only anterior, como ativa, sintética, com credencial e uma membership para conta sintética. A captura do navegador mostrava `gilbertoupt@gmail.com` preenchido, não o email SQL-LAB-A.

O email é introduzido pela pessoa no campo do browser; os gestores de passwords continuam suportados. Antes de testar o cliente, substituir qualquer autofill pelo email correto. Para Superadmin, selecionar o perfil Superadmin e usar o username de Superadmin.
