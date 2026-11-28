# MC Client Access UX 02 — release DEV

Data: 2026-11-28 (UTC)
Branch: `feature/mc-client-access-ux-02`
Implementação: `88631d2dd87a63b5ef2d8095545c921027778ddf`
Release Core: `atlas-mc-client-access-ux-02-88631d2`

## Causa e âmbito

A interface de ativação não oferecia o Google como percurso primário e os emails de ativação/recuperação continuavam sem templates responsivos, idioma selecionável e cópia própria para cada ação. A configuração anterior gerava ligações no domínio `core.47flare.com`, inconsistente com o endereço público do Mission Control.

A correção usa o mailer, os tokens, o login local, o fluxo OAuth e a associação de identidades já existentes no Core. Os convites continuam de utilização única e com validade de 48 horas; a recuperação mantém a validade de 30 minutos. Os tokens continuam armazenados como hashes e nas ligações são colocados no fragmento, não no caminho nem na query. Não houve alteração de schema, RBAC, contas ou permissões.

As contas podem definir o idioma dos emails de acesso (PT ou EN) nas definições da ficha. Convites sem preferência usam PT. Recuperação iniciada pelo próprio utilizador usa o idioma preferido do pedido HTTP. Convite, reenvio e recuperação têm templates, assuntos e conteúdo separados.

## Ficheiros de runtime

- `core/administration.py`
- `core/administration_routes.py`
- `core/client_access.py`
- `core/local_auth.py`
- `core/password_recovery.py`
- `core/phase_b_routes.py`
- `core/standalone_google.py`
- `core/transactional_mail.py`
- `templates/core_account_infrastructure.html`
- `templates/standalone_client_activate.html`
- `templates/standalone_login.html`
- `templates/emails/client_invitation_en.html`
- `templates/emails/client_invitation_en.txt`
- `templates/emails/client_invitation_pt.html`
- `templates/emails/client_invitation_pt.txt`
- `templates/emails/password_reset_en.html`
- `templates/emails/password_reset_en.txt`
- `templates/emails/password_reset_pt.html`
- `templates/emails/password_reset_pt.txt`

## Validação

- `py_compile`/compilação em memória dos oito módulos Python: passou.
- Parsing Jinja dos oito templates HTML usados pelo login, ativação e email: passou.
- Suite focada de email, recuperação, contas, Google e jornada do cliente: **54 testes passaram**.
- Os testes confirmam PT/EN separados, HTML e texto simples, logo e estilos de email, expiração visível, reenvio distinto do primeiro convite, token de ativação e recuperação de utilização única, associação Google apenas com email verificado coincidente, convite expirado/reutilizado e isolamento entre contas.
- Browser público sem sessão: login verificado visualmente em desktop (1280×720) e a 390×844; largura do documento móvel = 390 px, sem overflow horizontal. O botão Google aparece antes dos campos de password.
- Ativação pública sem token verificada a 390×844: botão Google destacado antes da alternativa local, sem overflow horizontal.
- Não foi submetido um login Google com identidade real nem enviado email a destinatário real. O callback e a associação foram verificados com identidades sintéticas no conjunto de testes.

## Integração e publicação

- Release base confirmada imediatamente antes da publicação: `atlas-resource-revalidate-01-9301243`.
- Os 12 ficheiros de runtime existentes na candidata foram comparados byte a byte com essa release; coincidiam com o commit fonte de base `836ef95`. O overlay acrescentou/alterou somente os 19 caminhos enumerados acima. As alterações mais recentes de revalidação de recursos, SFTP multiprofile e composição dos plugins foram preservadas.
- Candidata criada por clone integral da release ativa e overlay seletivo. Preflight confirmou exatamente os 19 ficheiros runtime, compilação Python e parsing Jinja.
- Backup privado: `/opt/47flare-core-standalone/private-backups/mc-client-access-ux-02-20261128T014405Z`. Contém **13** cópias SQLite feitas pela Online Backup API; todas passaram `integrity_check` e `foreign_key_check`. Diretório privado `0700`, bases e manifesto `0600`. Nenhuma base foi restaurada ou alterada pela publicação.
- Promoção atómica de `current`; reiniciados apenas `47flare-core-standalone.service` e `47flare-core-plugin-worker.service`.
- Rollback de código: `/opt/47flare-core-standalone/current-rollback-atlas-mc-client-access-ux-02-88631d2` → `atlas-resource-revalidate-01-9301243`. Em rollback, manter os dados SQLite atuais; não restaurar snapshot anterior sem diagnóstico específico.
- Pós-publicação: Core e worker `active`; health HTTPS público **200**; os oito plugins mantiveram `Desired=Applied=true` na composição `b224646cf7bd`.
- Branch publicada no GitHub por push normal através de `dev/plugin-dev.ps1 publish`, sem merge.

## Pendências

- Fazer uma autenticação ponta a ponta no Google com uma identidade de teste controlada e recebimento de email numa caixa de teste autorizada. Estes ensaios não foram feitos para não usar identidade ou destinatário real sem autorização.
- A password provisória continua indisponível; o fluxo de ativação local e o fluxo Google existentes são as formas suportadas.
