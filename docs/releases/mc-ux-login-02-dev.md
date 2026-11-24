# MC-UX-LOGIN-02 — DEV

- Branch: `feature/mc-ux-login-02`
- Local source commit: `7b303e597e5fcfec2944b415258a57be799549cf`
- GitHub branch at implementation sync: `e52ab9a8064e54708bda27e6141e3bbd02288fb` (parent `241be591b2b6fccd38251cecc804c132e82d66fb`, the then-current `feature/mc-auth-04` head)
- Base active Core release verified before deployment: `atlas-mc-auth-04-f3faccc`
- DEV release: `/opt/47flare-core-standalone/releases/mc-ux-login-02-7b303e5`
- Active pointer after deployment: `/opt/47flare-core-standalone/current`
- Database backup: `/opt/47flare-core-standalone/private-backups/mc-ux-login-02-7b303e5-20261124T183951Z/standalone.sqlite3` (online SQLite backup; integrity check `ok`, foreign-key check has 0 errors)

## Integração

O login liga para `/dashboard/forgot-password`. O pedido usa o endpoint Terra `POST /auth/password-recovery` com o token CSRF da sessão Core. A página de redefinição lê o token apenas do fragmento (`#token=…`), remove o fragmento do histórico/URL visível e solicita CSRF em `GET /auth/password-reset/csrf`; depois envia `POST /auth/password-reset` em JSON. Respostas distinguem pedido aceite, token inválido/expirado, sucesso e indisponibilidade sem revelar se uma conta existe.

O endpoint `/dashboard/login/google`, o callback, o backend `core/password_recovery.py`, as identidades, as sessões e as permissões não foram alterados. A release foi criada como cópia da release activa, substituindo apenas os templates, o registo das páginas e o JavaScript de apresentação.

## Verificação DEV

- Testes sintéticos locais: 45 testes passaram, incluindo recuperação, transporte de email stub e configuração Google.
- `node --check core/static/password-recovery.js` e `git diff --check` passaram.
- Navegador real em desktop: abriram a página de pedido e a de redefinição; pedido a endereço sintético `.invalid` recebeu a resposta genérica; token sintético inválido foi rejeitado e mostrou a opção para pedir outra ligação.
- Botão Google encaminhou para o selector oficial Google com callback configurado em `https://mc.47flare.com/auth/google/callback`. Não foi seleccionada uma identidade nesta verificação.
- A página de login foi inspeccionada visualmente em desktop. As regras responsivas existentes foram preservadas/reutilizadas; não foi possível confirmar um viewport de dispositivo móvel através da automação de navegador desta sessão.
- A verificação HTTP de saída executada no container recebeu 502 do proxy público; a validação subsequente pelo navegador real abriu as páginas e completou as duas interacções sintéticas. Não foram expostos tokens ou credenciais em logs de aplicação.
- Não foi usado endereço de utilizador real, não foi consumido token válido e não foi alterada password de conta.

## Pendências

O contrato MC-AUTH-04 exige validar entrega SMTP numa caixa sintética controlada e executar o ciclo completo de recuperação e novo login nessa identidade. Os testes com transporte stub e as interacções sintéticas confirmam o contrato HTTP/UX, não a entrega de correio nem o ciclo completo. Também fica por fazer uma verificação real em viewport móvel e a validação de sessão existente/logout.

## Rollback

A release anterior `atlas-mc-auth-04-f3faccc` foi preservada. Para reverter, apontar atomicamente `/opt/47flare-core-standalone/current` para essa release e reiniciar apenas `47flare-core-standalone.service`. A SQLite não foi migrada nem restaurada; o backup acima é preservado fora do repositório.

## Correção do envio SMTP

- Causa: `mx.47flare.com` é encaminhado dentro do CT 47000 para o endereço privado `10.20.20.5` pela WireGuard. As portas SMTP 465 e 587 nesse destino expiravam.
- Correção: o Core passou a usar `smtp.47flare.com`, o nome público dedicado ao envio SMTP. A porta configurada continua 465 com `SMTP_SSL` e validação normal da cadeia e do nome do certificado. STARTTLS em 587 também foi verificado.
- Validação: hostname público, certificado TLS, EHLO, autenticação SMTP e remetente `support@47flare.com` foram confirmados. A validação de remetente usou `RSET`; não foi enviada mensagem durante o teste de transporte.
- A origem HTTPS do reset continua `https://mc.47flare.com`. DNS, firewall, Stalwart, Maily e WireGuard não foram alterados.
- O ciclo real de recuperação permanece por validar até existir uma identidade sintética ativa ligada a uma inbox de teste entregável. As identidades locais E2E atuais usam `example.test` e não recebem correio; não foi alterada nenhuma identidade real.
