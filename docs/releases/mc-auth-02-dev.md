# MC-AUTH-02 — candidata DEV

Release ativa `atlas-mc-auth-02-5ad3203`; código `5ad3203`, branch `feature/mc-auth-02`.

O bootstrap Google é opcional e está desativado enquanto não existir `google-bootstrap.json` no diretório privado da instância. O ficheiro deve ser configurado pelo proprietário com as chaves `admin_user_id` e `google_subject`, ambos obtidos por um processo autenticado e verificado; não inferir o subject a partir do email. A associação é transacional e o evento persistente `auth.google_bootstrap_consumed` impede reutilização, mesmo que o ficheiro permaneça. Só um Superadmin ativo existente pode ser associado. Não colocar o ficheiro, o subject ou segredos no Git.

Um convite de cliente pode iniciar Google através de POST protegido por CSRF. O digest do convite fica ligado ao state OAuth na sessão; após validação Google o convite e a associação são consumidos atomicamente, com comparação do email verificado e pertença ativa. A sessão usa o mecanismo normal do Core. A opção anterior de password continua disponível.

Pré-publicação: 69 testes focados passaram. Em DEV: `/core/health`, `/dashboard/login` e `/dashboard/activate` responderam 200; início Google 302; ativação Google sem CSRF 400; callback sem state 403; integridade SQLite `ok` e sem violações de foreign keys. Não houve login Google real nem associação administrativa ou cliente validada no DEV. A falha anterior do callback continua por diagnosticar no percurso real.

Backup privado: `/opt/47flare-core-standalone/backups/mc-auth-02-20261124T051623Z`; sete cópias SQLite feitas pela API de backup e verificadas, mais configuração da instância. Release anterior preservada: `/opt/47flare-core-standalone/releases/atlas-mc-login-01c-oauth-state-urlfix-c1b3a58`.

Rollback de código: repor atomicamente o symlink `current` para a release anterior e reiniciar somente `47flare-core-standalone.service`, depois verificar HTTPS health. Não restaurar SQLite sobre alterações posteriores sem análise. Identidades já associadas e convites já consumidos são dados persistentes e não são automaticamente revertidos pelo rollback de código.
