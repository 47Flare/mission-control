# Atlas — autenticação standalone e proteção de login

## Âmbito

Commit anterior: `a0bfb724b283256aab4ef6dea43430fdb8452785`.

Este endurecimento mantém as identidades, credenciais e sessões no Core standalone e na SQLite existente. Aplica-se ao login Superadmin e ao login de clientes, sem alterar o Edge/Caddy. A Basic Auth continua ativa até rotação da password temporária e coordenação do operador Edge.

## Limites persistentes

- Falhas de password por identidade: 1–2 sem bloqueio; 3 = 5 minutos; 4 = 10; 5 = 20; 6 = 40; 7 = 80; a partir de 8 duplica progressivamente, limitado a 24 horas.
- Os bloqueios são consultados e atualizados na SQLite através de transações `BEGIN IMMEDIATE`; reinícios preservam o estado e os pedidos concorrentes não perdem incrementos.
- A identidade fica representada apenas por HMAC no limitador. O IP de origem também é HMAC; o Core usa apenas `REMOTE_ADDR` normalizado pelo middleware do proxy confiável. Headers arbitrários não são autoridade de identidade de origem.
- Limite adicional por origem: 30 tentativas por janela móvel de 5 minutos; excesso suspende a origem durante 5 minutos.
- Volume global: 120 tentativas por janela móvel de 5 minutos; excesso suspende admissões globais durante 1 minuto, até a janela expirar.
- Password correta durante bloqueio existente não cria sessão nem reduz o prazo. As respostas de falha são genéricas para identidade existente ou inexistente.
- Um login válido limpa os contadores da identidade, origem e volume global usados nesse pedido. Sem autenticação válida, os contadores da identidade reiniciam após 24 horas sem uma password inválida; as janelas de origem/global expiram após 5 minutos. Uma alteração autenticada de password limpa apenas o contador de identidade.
- O registo de falha de identidade é atómico. Pedidos já admitidos em simultâneo podem terminar a verificação antes de a falha concorrente seguinte gravar o bloqueio; os incrementos persistidos são serializados pela SQLite.

## Recuperação e password Superadmin

- No Dashboard, `/dashboard/account/password` exige sessão Superadmin, password atual, nova password com pelo menos 14 caracteres, confirmação e CSRF. A alteração incrementa a versão da sessão; a sessão atual termina e é necessário iniciar sessão novamente. A auditoria não contém passwords.
- Desbloqueio pontual no Dashboard exige Superadmin, POST com CSRF e confirmação do navegador. Limpa só o contador da identidade escolhida e grava timestamp, ator e ID interno de destino na auditoria.
- Recuperação local de bloqueio (sem HTTP): `python3 -m core.local_auth_admin unlock-admin-login --database /opt/47flare-core-standalone/instance/standalone.sqlite3`.
- Recuperação local de password perdida (sem HTTP): `python3 -m core.local_auth_admin recover-admin-password --database /opt/47flare-core-standalone/instance/standalone.sqlite3`.
- Os dois comandos de recuperação exigem root no CT, TTY interativo e confirmação; não aceitam passwords como argumentos, não têm valor predefinido e preservam o ID Superadmin. A recuperação da password revoga todas as sessões anteriores.

## HTTPS e Edge

O perfil HTTPS do CT valida a origem proxy confiável, hostname público e protocolo HTTPS, e define cookie `Secure`. Flask mantém `HttpOnly` e `SameSite=Lax`; os formulários mutáveis continuam sujeitos a CSRF. A Basic Auth do Caddy não foi removida. Antes da remoção, o proprietário roda a password temporária, valida login Core e o responsável Edge altera apenas o vhost `core.47flare.com`, com backup, validação e rollback próprios.

## Atualização e rollback

Antes da promoção: confirmar release ativa, cópia SQLite consistente, SHA-256, código e configuração preservados. O registo deve permanecer no Git; a base e segredos ficam privados no CT. Preservar a release anterior. Rollback da aplicação: retirar apenas o drop-in da release Atlas, `systemctl daemon-reload`, reiniciar a unidade e validar HTTP. Não restaurar uma SQLite anterior por cima de escritas posteriores sem reconciliação.
