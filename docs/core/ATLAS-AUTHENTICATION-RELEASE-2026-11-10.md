# Atlas — promoção de autenticação standalone

- Data: 2026-11-10 UTC
- Commit anterior: `a0bfb724b283256aab4ef6dea43430fdb8452785`
- Commit promovido: `f79694d8ae1f499724ec0db1d72d8c6ee20e9b48`
- Release ativa: `/opt/47flare-core-standalone/releases/atlas-auth-hardening-f79694d/app`
- Release anterior preservada: `/opt/47flare-core-standalone/releases/atlas-client-journey-b005383/app`
- Artefacto de código: `atlas-auth-hardening-f79694d.tar.gz`, 190281 bytes, SHA-256 `5373cf55e72ed0f3dc8540fb14152e84ef8dc334a2bb33c697ed5824fcdb7996`.
- Motivo: proteger login local de Superadmin e clientes com limites persistentes e progressivos; permitir troca de password autenticada e recuperação administrativa via TTY.

## Backup privado anterior à atualização

- SQLite online backup: `/opt/47flare-core-standalone/backups/standalone-before-atlas-auth-f79694d-20261110T163657Z.sqlite3`, 147456 bytes, SHA-256 `4083ed6394302dd54c8dee112cee42d0b07665f5aeef79b23a8cabe1b73ee1b2`, modo `0600`, `PRAGMA integrity_check=ok`.
- Unidade systemd e drop-ins: `/opt/47flare-core-standalone/backups/standalone-systemd-before-atlas-auth-f79694d-20261110T163657Z.tar.gz`, SHA-256 `4c2d385a4ab66078a75bfe6fbeb698a0f310f5af65a541a586fa110604fece2f`, modo `0600`.
- Backup e release anterior permanecem privados no CT; nenhum segredo, credential hash ou dado de cliente foi escrito no Git.
- Comparação depois da promoção confirmou `integrity_check=ok` e linhas de autenticação Superadmin idênticas ao backup. Não foram criadas identidades de cliente na base operacional.

## O que estava operacional e o que mudou

Antes: release `atlas-client-journey-b005383`, login Superadmin e cliente, ativação, seleção de conta, grants e isolamento por conta; TLS público com Basic Auth ainda ativo.

Agora: os dois logins usam o mesmo limitador SQLite; 3 falhas de password bloqueiam 5 minutos, duplicando até ao máximo de 24 horas; há limites adicionais de 30 tentativas/origem/5 minutos e 120 tentativas globais/5 minutos. Origem e identidade são mantidas como HMAC. O Core oferece alteração de password Superadmin autenticada no Dashboard e recuperação local TTY com privilégios OS. As rotas administrativas continuam a recusar utilizadores não autenticados.

## Verificação

- Windows/worktree: 41 testes dirigidos passaram, cobrindo login, sessão, CSRF, progressão, reset, volume global, concorrência, troca de password, recuperação, ativação e isolamento cliente. Após o ajuste final de pré-verificação atómica, os quatro testes críticos de limite/concorrência e login de cliente voltaram a passar; `compileall` e `git diff --check` passaram.
- CT/Linux como `flarecore`: 18 testes locais de autenticação passaram, excluindo um teste auxiliar incompatível com o `FlaskClient.get_cookie` da versão Flask do CT; seis testes da jornada cliente passaram em SQLite sintética isolada.
- Após restart: serviço `active/running`, `flarecore:flarecore`, listener `192.168.1.100:18770`, `WorkingDirectory` na nova release.
- HTTP interno pelo perfil proxy confiável: login admin, login cliente e ativação `200`; password account sem sessão `303`; administração Core e Plugin Manager sem sessão `401`; recursos cliente sem sessão `303`.
- Cookie verificado sem divulgar o respetivo valor: `Secure`, `HttpOnly`, `SameSite=Lax`.
- HTTPS público validado com verificação de certificado (`curl` TLS verify result `0`); a resposta sem Basic Auth é `401`, conforme esperado enquanto a proteção Edge continua ativa.

## Estado Edge e passo pendente

O Caddy não foi alterado nem recarregado. A Basic Auth continua ativa apenas como proteção já existente. O proprietário ainda tem de substituir a password temporária Superadmin e confirmar novo login Core. Só depois o responsável Edge poderá aplicar a alteração limitada ao vhost `core.47flare.com`, fazer backup privado, validar/recarregar Caddy e testar o login público sem Basic Auth. O TLS público está válido; login Core público ainda não foi testado porque o vhost mantém Basic Auth.

## Rollback

Remover apenas `/etc/systemd/system/47flare-core-standalone.service.d/zzz-atlas-auth-hardening.conf`, executar `systemctl daemon-reload` e reiniciar `47flare-core-standalone.service`. O drop-in anterior `zz-atlas-client-journey.conf` aponta novamente para a release preservada. A atualização não altera o esquema SQLite; não restaurar o backup sobre escritas posteriores.
