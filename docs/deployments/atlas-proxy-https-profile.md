# Core standalone — perfil HTTPS atrás de proxy

## Estado da preparação

- Branch: `feature/atlas-core-administration`.
- Commit do código: `5b7e5ed3ad0411a1f48f6a175dc0b42ddbf3949f`.
- Artefacto: `C:\Users\Montas\Documents\47flare\release-lab\atlas-proxy-https-5b7e5ed\atlas-proxy-https-5b7e5ed.tar.gz`.
- SHA-256 do artefacto: `5f98dab75f0fafeec8bb871e860083a8c342703ae111571e8b09a9021efb726f`.
- Cópia staged no CT 47000: `/opt/47flare-core-standalone/releases/atlas-proxy-https-5b7e5ed/`.
- Perfil ativo antes desta candidata: `lan-http` em `/opt/47flare-core-standalone/releases/atlas-1def33d/app`.
- Perfil atual: `proxy-https` em `/opt/47flare-core-standalone/releases/atlas-proxy-https-5b7e5ed/app`.
- O staging da candidata não alterou o serviço; a ativação coordenada está registada abaixo. O operador Edge recarregou apenas o Caddy no CT 47001; DNS, firewall e SQLite schema não foram alterados nesta intervenção.
- Caddy Basic Auth adicional foi escolhido pelo proprietário e está configurado no vhost privado. Password e hash não estão no repositório nem no artefacto.
- Validação Linux da candidata: 9 testes WSGI passaram; `compileall` passou; pacote não contém bytecode. O login LAN respondeu `200` após o staging; depois da ativação em perfil proxy, a origem LAN direta passou a ser recusada.

## Perfis

- `lan-http`: preserva a configuração atual, com cookies Secure desligados para a avaliação LAN HTTP.
- `proxy-https`: requer `FLAREBO_STANDALONE_TRUSTED_PROXY` (IP ou hostname interno resolvível) e `FLAREBO_STANDALONE_PUBLIC_HOST=core.47flare.com`. O WSGI só aceita o peer de proxy resolvido no arranque, exige `X-Forwarded-Proto: https`, valida Host e, se presente, `X-Forwarded-Host`, ignora forwarded metadata não usada e configura `SESSION_COOKIE_SECURE=True`.
- Host e proxy são configuração de ambiente; nenhum IP foi codificado na aplicação. Para a Edge atual, usar o hostname interno `edge.int.47flare.com` quando a resolução DNS estiver disponível.

## Estado do endpoint público

O operador Edge validou e recarregou apenas o Caddy no CT 47001. HTTPS externo negociou TLS 1.3 com certificado Let's Encrypt. Sem Basic Auth, `/`, `/dashboard/login` e `/dashboard/admin/plugins` devolvem `401`; o Dashboard anterior continua a responder `200` e a porta pública `18770` está fechada. O perfil Core permanece `proxy-https` no CT 47000 e confia no peer `192.168.1.101`.

**A autenticação Basic Auth correta e o login através do vhost ainda não foram validados.** A credencial não está disponível num gestor ligado ao espaço; mantém-se protegida e não foi divulgada. Para concluir o acesso, o proprietário deve ligar o cofre, gerar e guardar uma credencial nova, substituir o hash no vhost, recarregar apenas o Caddy e validar um pedido autenticado e o fluxo de login.

## Ativação coordenada em CT 47000

- Data/hora: 2026-11-10, 12:58–13:01 UTC.
- Antes da alteração, o serviço estava em `atlas-1def33d/app`, perfil `lan-http`.
- Backup privado da unidade e drop-ins systemd: `/opt/47flare-core-standalone/backups/standalone-systemd-before-proxy-https-5b7e5ed-20261110T125803Z.tar.gz`.
- SHA-256: `0ceb2b3463e25ba7a6d45bb22554b98461fb65a06216ca6b36ce73ee8f7116d5`; proprietário/permissões `root:root`, `0600`.
- Drop-in adicionado: `/etc/systemd/system/47flare-core-standalone.service.d/https-profile.conf`.
- Configuração ativa: WorkingDirectory em `/opt/47flare-core-standalone/releases/atlas-proxy-https-5b7e5ed/app`; perfil `proxy-https`; proxy confiável `192.168.1.101`; hostname `core.47flare.com`.
- Durante a transição, o primeiro arranque usou o WorkingDirectory da release anterior e foi recusado pelo guard WSGI `lan-http`. Corrigi o mesmo drop-in para a candidata staged e reiniciei apenas a unidade standalone; o serviço está agora `active` e a escuta mantém-se em `192.168.1.100:18770`.
- A partir do CT 47001, com `Host` e headers `X-Forwarded-*` controlados: `/dashboard/login` `200` e cookie marcado `Secure`; `/dashboard/` `302`; Plugin Manager e administração Core sem sessão `401`; esquema HTTP encaminhado `400`; host incorreto `421`.
- Um pedido direto da estação LAN não proxyada à porta 18770 foi recusado com `403`.
- A linha de autenticação Superadmin, comparada em memória com o backup SQLite pré-promoção, permaneceu idêntica. SQLite: `integrity_check=ok`.
- O operador Edge confirmou HTTPS público com TLS 1.3 e certificado Let's Encrypt; pedidos sem Basic Auth dão `401` nas rotas testadas. Não foi validado pedido com credenciais corretas nem login através do vhost. O Dashboard anterior continua `200`; não foram alterados os restantes vhosts.

### Rollback do Core

Remover apenas `/etc/systemd/system/47flare-core-standalone.service.d/https-profile.conf`, executar `systemctl daemon-reload` e `systemctl restart 47flare-core-standalone.service`. A configuração `atlas-gunicorn.conf` volta a selecionar `/opt/47flare-core-standalone/releases/atlas-1def33d/app`, com perfil unitário `lan-http`. Não é necessário restaurar a SQLite. O backup systemd privado indicado acima permanece disponível.

## Limites

O perfil Core não altera diretamente o Caddy. HTTPS e a barreira Basic Auth estão ativos, mas a credencial correta e o fluxo autenticado continuam por validar até existir um cofre ligado e ser feita a rotação da credencial. Não inserir no manifesto passwords, hashes Basic Auth, cookies, tokens ou dados da SQLite operacional.
