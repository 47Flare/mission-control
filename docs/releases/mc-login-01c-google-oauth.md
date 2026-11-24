# MC-LOGIN-01C — ativação Google OAuth no DEV

Data: 2026-11-24

## Estado publicado

- Host: `https://mc.47flare.com`.
- Callback configurada no Core: `https://mc.47flare.com/auth/google/callback`.
- Projeto OAuth existente: `flare-authentication`.
- Distribuição/cliente OAuth reutilizados do ficheiro protegido legado; o ficheiro legado não foi alterado.
- Configuração nova do Core: `google-oauth.json` em `instance`, propriedade `flarecore`, modo `0600`; valores secretos omitidos deste registo.
- Release anterior preservada: `/opt/47flare-core-standalone/releases/atlas-mc-login-01b-f810898-20261124`.
- Release de diagnóstico: `/opt/47flare-core-standalone/releases/atlas-mc-login-01c-provider-diagnostics-89e6e25`.
- Release ativa: `/opt/47flare-core-standalone/releases/atlas-mc-login-01c-authlib-fix-d217e91`.
- Backups privados: `mc-login-01c-20261124T024549Z`, `mc-login-01c-oauth-diagnostic-20261124T030218Z` e `mc-login-01c-authlib-fix-20261124T030803Z` em `/opt/47flare-core-standalone/backups/`.
- Health HTTPS em `mc.47flare.com` e no host de compatibilidade `core.47flare.com`: HTTP 200.
- Início OAuth: HTTP 302. Callback sem parâmetros: HTTP 403 fail-closed.

## Diagnóstico e correção

O primeiro callback chegou ao Core e consumiu o `state`, mas falhou na troca/validação do token. Foi ativado diagnóstico privado que regista apenas tipo de exceção e códigos OAuth allowlisted, sem mensagens, resposta do fornecedor, código de autorização, tokens ou credenciais.

O diagnóstico real mostrou `TypeError` durante o provider exchange. O Core usa Authlib 1.9.3; `authorize_access_token()` extrai `code` e `state` do pedido Flask e passa-os ao fetch interno. O adaptador também passava `code=code`, duplicando o argumento `code` e lançando `TypeError` antes do endpoint de tokens.

O adaptador agora confirma que o código recebido pelo Core coincide com o parâmetro do pedido GET e chama `authorize_access_token()` sem repetir `code`. A validação de `state`, `nonce`, issuer, audience e `email_verified` mantém-se.

## Validação real e estado da identidade

- O Google apresentou consentimento dos scopes já declarados `openid`, `email` e `profile`; autorização do operador foi obtida antes de continuar.
- O browser regressou ao callback HTTPS do Core. A troca/validação Google deixou de produzir `provider_error`.
- O Core devolveu “Conta Google não associada a um utilizador ativo.” A consulta apenas agregada confirmou seis clientes ativos e um Superadmin, sem associações `google` em `core_authentication_methods`.
- A recusa é esperada: a associação é por subject verificado e não por email. Não foi criada associação, sessão ou privilégio por esta tentativa.
- Por isso, ainda não estão comprovados login Google autorizado, sessão persistente, logout, nem os papéis Superadmin/Cliente. O fluxo de permissões não foi artificialmente contornado.

## Testes

- `test_core_identity_oauth.py`: 19 aprovados.
- `test_core_host_adapters.py`: 9 aprovados.
- `git diff --check`: aprovado.
- No DEV: serviço Core ativo; health 200; rota de início 302; callback sem parâmetros 403; host antigo de compatibilidade health 200.

## Rollback

O código não altera esquema ou dados. Para regressar à release anterior, apontar atomicamente `/opt/47flare-core-standalone/current` para `/opt/47flare-core-standalone/releases/atlas-mc-login-01b-f810898-20261124` e reiniciar apenas `47flare-core-standalone.service`. A release de diagnóstico e as duas releases anteriores permanecem intactas. A configuração `instance/google-oauth.json` pode ser removida para desativar OAuth após o rollback; o ficheiro legado permanece intocado. Não restaurar SQLite, pois não houve migração.

## Intervenção restante

Para testar um login Google autorizado, um Superadmin deve primeiro autenticar-se pelo login local normal, abrir a área autenticada de Superadmins e executar “Associar Google” com reautenticação e CSRF. Isso cria uma associação explícita para o subject escolhido. A identidade de Cliente exige um fluxo oficial de associação para cliente ou uma identidade de teste já associada; atualmente não existem associações Google e a rota publicada de ligação só permite associação pelo próprio Superadmin. Não associar utilizadores por coincidência de email nem alterar diretamente a SQLite.

Branch `feature/mc-login-01`; commits de código: `89e6e25736200980d0f5d9f5720eab2f7c3acf98` (diagnóstico sanitizado) e `d217e9163e5da12166fbd1ac8431c7e06487bf1b` (correção Authlib). Este registo é acrescentado depois da validação e não contém material de autenticação.

