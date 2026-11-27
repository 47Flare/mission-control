# MC Client Access 01 — release DEV

Data: 2026-11-27 (UTC)  
Branch/commit: `feature/mc-client-access-01` / `6c4dd9a05f8b0621bebd62b3b05f0ea10c669171`  
Release Core: `atlas-mc-client-access-01-6c4dd9a`

## Origem e âmbito

A ficha de conta permitia criar o convite apenas no fluxo inicial, sem oferecer uma forma segura de o reenviar ou iniciar posteriormente a ativação. As ações de recuperação e associação Google não estavam expostas na ficha. Esta alteração reutiliza o modelo Core de utilizadores, tokens de ativação/recuperação, mailer, sessões e ligação Google já existente. Não introduz OAuth novo, contratos, tabelas, identidades duplicadas, grants, nem credenciais provisórias.

O Core ativo antes da publicação era `atlas-sftp-multiprofile-b3e3715`. A candidata foi clonada dessa release completa e recebeu apenas os oito ficheiros runtime abaixo. As restantes mudanças da release base, incluindo o SFTP multiprofile, foram preservadas. Não houve alteração de schema nem escrita em contas de clientes durante a promoção.

## Ficheiros runtime publicados

- `core/administration.py`
- `core/administration_routes.py`
- `core/dashboard_shell.py`
- `core/password_recovery.py`
- `core/phase_b_routes.py`
- `core/standalone_google.py`
- `templates/core_account_infrastructure.html`
- `templates/dashboard_modular.html`

Os testes atualizados em `tests/test_core2_phase_b.py` e `tests/test_standalone_google_configuration.py` foram executados localmente e não fazem parte da sobreposição runtime.

## Segurança e comportamento

- A ficha mostra contactos, papel, estado e métodos de autenticação sem revelar tokens ou hashes.
- Convites/reenvios usam o token de ativação Core existente, de utilização única e 48 horas; o registo de email/auditoria não inclui o token em claro.
- A recuperação de password usa o `PasswordRecoveryStore` e o mailer Core existentes; só é mostrada quando o utilizador tem credencial local e o serviço de recuperação/email está configurado. Falha de envio cancela o token pendente.
- A associação Google começa na sessão do próprio cliente e passa pelo callback existente. O Core exige a identidade autenticada e email Google verificado, sem associação automática por coincidência de email. Callback e configuração OAuth não foram alterados.
- Revogar sessões exige utilizador ativo associado à conta indicada, incremento de `session_version` e auditoria. IDs de outra conta são recusados.
- Password provisória não é oferecida: o mecanismo existente não cumpre os requisitos pedidos de expiração independente e substituição segura.

## Validação

- `py_compile` dos módulos alterados: passou.
- Parsing Jinja das templates alteradas: passou.
- Suite focada Core/contas, Google, jornada cliente e recuperação: **45 passaram**, 2 excluídos por incompatibilidade pré-existente no teste de login redirecionado (espera um CSRF na sessão após GET que redireciona), 4 avisos; 3 subtestes aprovados.
- Ensaios sintéticos de ponta a ponta: convite emitido e token guardado como SHA-256, token de ativação de utilização única, recuperação local de utilização única, login do cliente após ativação, invalidação da sessão anterior depois da recuperação, revogação entre contas negada, associação Google no callback com identidade sintética verificada, e pedidos anónimos/sem CSRF negados.
- A conta real da Patrícia não foi utilizada. Não foi feito login Google com um utilizador real nem envio de email para destinatário real. O browser disponível tinha uma sessão Superadmin; foi observado apenas o Dashboard e fechado sem alterar contas. Por isso, não se declara QA visual autenticada de uma ficha de cliente real.

## Publicação, backup e rollback

- Base verificada imediatamente antes da troca: `/opt/47flare-core-standalone/releases/atlas-sftp-multiprofile-b3e3715`.
- Candidata criada por clone integral da base e overlay allowlist; preflight passou com Core API `1.1.0`, composição ativa `8727f6861cb8…`, Python compile e Jinja parse. Diff runtime limitado aos oito ficheiros acima.
- Backup anterior: `/opt/47flare-core-standalone/private-backups/mc-client-access-01-20261127T232117Z` (permissões 0700; manifesto e ficheiros 0600). Oito bases SQLite foram copiadas por online backup; integrity check passou e não reportou violações de foreign key. O diretório contém também a origem overlay. O backup não foi restaurado.
- Rollback de código preservado: `/opt/47flare-core-standalone/current-rollback-atlas-mc-client-access-01-6c4dd9a` → `atlas-sftp-multiprofile-b3e3715`.
- Promoção atómica de `current` e restart apenas de `47flare-core-standalone.service` e `47flare-core-plugin-worker.service`. Ambos estão ativos; `https://mc.47flare.com/core/health` respondeu HTTP 200 (`{"status":"ok"}`). O estado oficial reportou os oito plugins `Desired=Applied=true`, composição `2d74ff66929c`.
- Rollback de código: trocar atomicamente `current` para o destino do symlink acima e reiniciar apenas Core e worker. Manter as bases de dados atuais durante rollback de código; não restaurar backup SQLite sobre escritas posteriores sem diagnóstico de integridade específico.

## GitHub e pendências

O commit de implementação foi publicado na branch de missão pelo mecanismo `dev/plugin-dev.ps1 publish`. Este registo é acrescentado num commit subsequente na mesma branch. Não houve merge para `main`/`develop`.

Pendências: QA visual autenticada com uma conta sintética e destinatário de teste controlado; eventual correção dos dois testes preexistentes do login redirecionado; credencial provisória permanece indisponível pelas limitações acima.
