# Atlas — evolução de identidades (2026-11-11)

## Registo da intervenção

- Data: 2026-11-11, Europe/Lisbon.
- Commit de identidade: `46beba8c00df5f5a08bc35efeb1ae171492ed441`; correção PT/EN: `f4a85d75a0c22933609cee53f06bb1a4ee1c6470`.
- Release anterior: `atlas-auth-hardening-f79694d` (código `f79694d8ae1f499724ec0db1d72d8c6ee20e9b48`).
- Release instalada: `atlas-identity-evolution-f4a85d7`; a primeira release de identidade `atlas-identity-evolution-46beba8` foi preservada.
- SHA-256 do artefacto de identidade: `a7f25d019b428481db7fab34143fc6c276893c3c2e08e649d4cd525aede0cd9f`.
- SHA-256 do artefacto final PT/EN: `6127ae59f77403f3b82e2381985f3ff20bce42f5e110e1688ec8f6ee969418d4`.
- Motivo: email como identificador de login e gestão de múltiplos Superadmins, mantendo o User ID estável.
- Dados preservados: SQLite operacional, hash da password Superadmin, User ID, memberships, grants, inventário e sessões existentes (as sessões da conta alterada são invalidadas por epoch).
- Backup SQLite consistente (privado): `/opt/47flare-core-standalone/backups/standalone-before-atlas-identity-46beba8-20261111T100339Z.sqlite3`.
- SHA-256 SQLite: `ebae6d07a4f6c8668b2cf05d70e834ce32d4597dfd4e4a7acba598c8e1d63fa4`; `integrity_check=ok`; modo `0600`.
- Backup da unidade e drop-ins systemd (privado): `/opt/47flare-core-standalone/backups/systemd-before-atlas-identity-46beba8-20261111T100339Z.tar.gz`.
- SHA-256 systemd: `1965f0c8c7cf2c4a2dccc5922aa9d27ca19dae0930d97e1f264aceb5052ad18a`; modo `0600`.
- Artefacto privado da release: `/opt/47flare-core-standalone/backups/atlas-identity-evolution-46beba8.tar.gz`; SHA-256 `a7f25d019b428481db7fab34143fc6c276893c3c2e08e649d4cd525aede0cd9f`.
- Segundo backup SQLite consistente (privado, antes da correção PT/EN): `/opt/47flare-core-standalone/backups/standalone-before-atlas-identity-f4a85d7-20261111T101507Z.sqlite3`; SHA-256 `c6bb1fae383cd848dd8c0df4ab39375b916acc5b792fe1b4dc7a7bbd9eb96513`; integridade `ok`, modo `0600`.
- Segundo backup systemd (privado): `/opt/47flare-core-standalone/backups/systemd-before-atlas-identity-f4a85d7-20261111T101507Z.tar.gz`; SHA-256 `c203d299039476270c155c4999c76378d9be12fcb1068a96569719d20cb89e3c`; modo `0600`.
- Artefacto privado final: `/opt/47flare-core-standalone/backups/atlas-identity-evolution-f4a85d7.tar.gz`; SHA-256 `6127ae59f77403f3b82e2381985f3ff20bce42f5e110e1688ec8f6ee969418d4`.
- Rollback de código: parar `47flare-core-standalone.service`, alterar o `WorkingDirectory` do drop-in dedicado para `/opt/47flare-core-standalone/releases/atlas-identity-evolution-46beba8/app`, executar `systemctl daemon-reload` e iniciar o serviço. Este rollback mantém o esquema v2 e a base atual. A release original `atlas-auth-hardening-f79694d` permanece preservada; voltar a ela exige também restaurar a cópia pré-migração apenas se não existirem escritas posteriores.

Comando de rollback para a release anterior de identidade, executado dentro do CT 47000 como root:

```sh
systemctl stop 47flare-core-standalone.service
printf '[Service]\nWorkingDirectory=/opt/47flare-core-standalone/releases/atlas-identity-evolution-46beba8/app\n' > /etc/systemd/system/47flare-core-standalone.service.d/zzzz-atlas-identity-evolution.conf
systemctl daemon-reload
systemctl start 47flare-core-standalone.service
systemctl status 47flare-core-standalone.service --no-pager
```

## Alterações

- Login local de cliente e Superadmin passa a exigir endereço de email normalizado; o Core não aplica regras de alias específicas de provedores.
- O procedimento `migrate-superadmin-email` renomeia apenas o login histórico esperado, confirma o endereço no TTY, atualiza o registo local existente e preserva o User ID e o hash da password.
- O Dashboard permite convidar Superadmins com token aleatório, hash na SQLite, validade de 48 horas e utilização única; o convidado define a própria password. A entrega do link é manual.
- Utilizadores clientes ativos podem ser promovidos mantendo User ID, associações e password. Revogar uma promoção restaura o papel cliente e invalida a sessão anterior. Revogar convites ou Superadmins de origem local desativa a conta.
- Todas as mutações administrativas exigem sessão Superadmin, CSRF e reautenticação por password. A operação impede autopromoção, autorrevogação e remoção do último Superadmin ativo, e regista auditoria.
- Google OIDC é opcional e reutiliza `CoreOAuthFlow`, o adaptador Authlib e o armazenamento SQLite de state/nonce. O login resolve apenas o `sub` já associado. A associação é iniciada por Superadmin autenticado, exige CSRF e reautenticação, e valida email verificado igual ao atual; nunca associa por coincidência de email.

## Google Cloud

Não reutilizar a configuração do fluxo legado, cujo callback pertence a outro host. Se o proprietário quiser ativar Google OIDC no Core, adicionar este URI autorizado no cliente OAuth do Google:

`https://core.47flare.com/auth/google/callback`

O client ID e o client secret devem ser instalados somente no ficheiro privado `google-oauth.json` da instância standalone, propriedade do utilizador do serviço e modo `0600`, com o formato:

```json
{
  "client_id": "<client-id>",
  "client_secret": "<client-secret>",
  "redirect_uri": "https://core.47flare.com/auth/google/callback"
}
```

Não guardar o ficheiro, valores, tokens ou subjects em Git. Sem esse ficheiro, os botões e endpoints Google não são ativados; o login local continua disponível.

## Edge

- Alteração autorizada limitada ao vhost `core.47flare.com`: removido apenas o bloco Basic Auth.
- TLS e as restantes diretivas do vhost foram preservados.
- Backup privado do vhost no CT 47001: `/root/caddy-backups/core-vhost-before-client-auth-20261111T092330Z.caddy`.
- SHA-256 do backup: `f51c9832d2f5347ca9d8983a85928b3e3c18c0363004dc6bbd7f197e98c89bd9`.
- SHA-256 do vhost alterado: `d5633df6061fdf537d5a12fb5c55a13a173349c59d8f7ee1b424a0e31ea2abdd`.
- Validação pública: TLS validado; login Core/cliente 200; rotas administrativas privadas sem sessão 401; recursos de cliente anónimo redirecionam para login.

## Estado operacional

- Release instalada no CT 47000: `atlas-identity-evolution-f4a85d7`, commit `f4a85d75a0c22933609cee53f06bb1a4ee1c6470`; release anterior de identidade e release pré-identidade preservadas.
- Migração: o login Superadmin foi alterado de `flareon` para o endereço fornecido pelo proprietário; verificação privada confirmou User ID e hash de password idênticos, um Superadmin ativo, esquema v2 e SQLite íntegra.
- Serviço após restart: `active/running`; listener TCP `192.168.1.100:18770`.
- HTTPS real após restart (TLS validado, `ssl_verify_result=0`): `/dashboard/login` 200, `/dashboard/client/login` 200, `/dashboard/activate` 200, `/dashboard/admin/core/superadmins` sem sessão 401, `/dashboard/admin/plugins` sem sessão 401 e `/dashboard/client/resources` sem sessão 303 para login.
- O formulário público de Superadmin apresenta campo de email. A password não foi submetida nesta validação; o hash ficou idêntico e a autenticação por email foi validada em testes locais. O último login real após a rotação de password já estava registado antes da migração.
- Google OAuth: não está ativo porque não existe `google-oauth.json` na instância. No cliente OAuth do Google, autorizar `https://core.47flare.com/auth/google/callback` e instalar o ficheiro privado descrito acima. Enquanto isso, `/dashboard/login/google` e o callback devolvem 404.
- Basic Auth: removida apenas no vhost `core.47flare.com`; TLS e rotas privadas Core mantidos.
- Testes locais: suite completa da primeira candidata — 1.032 passaram, 17 ignorados; testes dirigidos finais — 49, mais 14, mais 1 de configuração OIDC e 15 de regressão PT/EN/identidade, todos passaram.
- Testes locais: 1.032 passaram, 17 ignorados; depois, 49 testes dirigidos e mais 14 testes dirigidos passaram.
- Google OAuth: ainda não configurado na instância; a ausência de `google-oauth.json` mantém endpoints e botões Google desativados.
- Validação HTTP da candidata: acrescentar resultados concretos após a atualização.
