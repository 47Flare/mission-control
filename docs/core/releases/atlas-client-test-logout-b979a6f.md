# Atlas DEV — logout de clientes de teste com autenticação local

## Release

- Release ativa: `atlas-client-test-logout-b979a6f`.
- Commit de código: `b979a6f779ecd07b52838388e0614c20353e64fe`.
- Branch: `fix/atlas-client-test-logout-live`, baseada na release ativa `atlas-sql-manager-client-context-f77bf4b`.
- Arquivo standalone: SHA-256 `00c309c1f11f245248e0eb54560dacbd338a097a1843aed36d504ea4250d6998`.
- Release anterior preservada: `/opt/47flare-core-standalone/releases/atlas-sql-manager-client-context-f77bf4b/app`.

## Causa e correção

A rota `/dashboard/client/` não ativava o formulário de logout quando a autenticação era fornecida pelo `local_auth` do Core. A navegação comum já reconhecia essa extensão; a navegação cliente apenas reconhecia OAuth e o runner de laboratório. O template partilhado ocultava, assim, o formulário existente apesar da rota `/dashboard/logout` estar montada.

A condição da página cliente passou a reconhecer `47flare.identity.local_auth`. Não foram alterados autenticação, autorização, sessão, rota de logout ou CSRF. O teste de regressão confirma o formulário CSRF, o POST de logout e a exigência de nova autenticação no pedido seguinte.

## Backup e recuperação

Antes da publicação foi criado o backup privado:

`/opt/47flare-core-standalone/private-backups/atlas-client-test-logout-20261118T124547Z`

Inclui 6 bases SQLite copiadas pela Online Backup API e 5 ficheiros de configuração. Todas as bases passaram `integrity_check=ok`, com zero violações de foreign keys. SHA-256 do manifesto privado: `d573a84e6952ddafc97660890f834b11c0de573ed36101e7d2e42107f733ad8f`.

Não houve alteração de schema ou dados. Para rollback, apontar atomicamente `current` para `releases/atlas-sql-manager-client-context-f77bf4b` e reiniciar apenas `47flare-core-standalone.service`. Não é necessário restaurar as bases. O serviço de worker estava inativo antes da promoção e não foi iniciado.

## Validação

- Suíte focada de dashboard cliente, paridade HTTP de autenticação, preferências, composição e autenticação local: 39 testes aprovados.
- Compilação da alteração no host: aprovada.
- Restart do serviço standalone: concluído; unidade `active/running`, PID principal novo e `WorkingDirectory` em `current/app`.
- `current` resolve para a release desta correção.
- `/core/health` por HTTPS público: HTTP 200, corpo `{"status":"ok"}`.
- O endereço direto LAN `192.168.1.100:18770` expirou a partir do CT 47000 devido ao percurso/firewall local; esta observação não foi usada como indisponibilidade, e a validação HTTPS pública foi positiva.
- Chrome real com sessão cliente sintética: o menu Conta mostrou «Terminar sessão»; a submissão do formulário CSRF redirecionou para `/dashboard/client/login`; um novo pedido a `/dashboard/client/` permaneceu no login, confirmando que a sessão deixou de autorizar o acesso.
