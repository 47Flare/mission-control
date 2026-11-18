# Atlas DEV — Application Gateway v1

Data: 2026-11-18  
Branch: `feature/atlas-application-gateway-dev`  
Commit ativo: `91cb40bab09fa2d7c6ef62fa887f92b4d6bb590e`  
Release CT 47000: `atlas-application-gateway-v1-91cb40b`  
SHA-256 do arquivo standalone: `976c792a3e92149eee56090ce6dab4bd62287b375d2ee962f78a65ffde12e89c`

## Escopo

Deployment host-owned do contrato Application Gateway Authorization v1.0. A rota pública do demo é `https://core.47flare.com/application-gateway/demo/`. Caddy no CT 47001 encaminha apenas esse prefixo, usando TLS com CA privada e certificado cliente. O serviço proxy fica no CT 47000, protegido por mTLS e ACL da firewall dedicada. A API de autorização do Core também exige mTLS. O upstream é uma aplicação estática sintética em loopback, só GET/HEAD; não comunica com serviços de email ou SQL.

Os plugins consomem o lançamento com POST autenticado e protegido por CSRF para `/dashboard/application-gateway/launch/<target_id>`, enviando `account_id` e `resource_id`. O Core deriva a identidade/sessão e volta a validar membership, conta, serviço, plugin, permissão e recurso em cada pedido. Hosts, upstreams e credenciais nunca vêm do browser ou do plugin.

## Evidências observadas

- HTTPS real: `/core/health` 200; `/application-gateway/demo/health` 200; rota protegida sem handoff 401; `/dashboard/` 302.
- Caddy validou a configuração isolada do vhost e recarregou sem alterar outros vhosts.
- mTLS Edge → proxy: certificado aprovado 200; ausência de certificado recusada.
- mTLS do Gateway → host API: certificado válido e pedido incompleto 400 (TLS e rota alcançados); ausência de certificado recusada durante o handshake.
- Isolamento do upstream: listener apenas em `127.0.0.1:18774`; UID `flarecore` e Edge não chegaram ao upstream. UID `flaregateway` obteve 200.
- Unidades ativas: `47flare-core-standalone`, `atlas-application-gateway-firewall`, `atlas-application-gateway-upstream`, `47flare-application-gateway-host` e `47flare-application-gateway-proxy`. Core: `192.168.1.100:18770`; host API: `10.50.0.100:18771`; proxy: `10.50.0.100:18773`.
- 41 testes focados passaram, incluindo CSRF, sessão, handoff, revogação por pedido, expiração, replay, isolamento, falhas Core/upstream e mTLS. A regressão real de parâmetro de rota no wrapper mTLS foi reproduzida, corrigida e coberta.

## Limites

Esta release não integra phpMyAdmin, SQL Manager nem qualquer plugin específico. O upstream de demonstração não representa uma sessão autorizada de cliente. A rota sem handoff foi validada como 401; o lançamento a partir da UI de um plugin só ficará visível depois de o plugin consumidor adicionar a ação correspondente. Não houve operação SQL nem alteração de dados de plugins.

## Backup e rollback

Backups privados no CT 47000:

`/opt/47flare-core-standalone/backups/application-gateway-pre-fbe15f5-20261118T154727Z/`

- SQLite por Online Backup API; `integrity_check=ok`: `standalone.sqlite3` SHA-256 `15b25393caff3758f242e301d7aff56213440a8894e20f666e9f49379fb42b08`; `resource-registry.sqlite3` `91107c924c8ae8fa9a98ff89c01f0239133c7b3f7108eae8d3caade6e34df32f`; `plugin-state.sqlite` `7ca3bae29e8e4ad1f42e621ab50c2285094d635283d11078e7170249bc60d896`; `plugin-config.sqlite3` `0f6b771cfba89ac03c20f2de7041999f646a955e5ba73d1406c4bf68707ee3fd`.
- Unidade Core e drop-ins: `systemd/core-unit-and-dropins.tar.gz`, SHA-256 `be5be55896c5b4c3f52b28e2910a2babd5c45448151629e90f709cb2bb44ccac`.
- Firewall inicial: `systemd/nft-before.txt`, SHA-256 `08d1d1967bbb9a48691924300e3ed57066551a4accaaaaea1140414c5e8c0134`.
- Vhost anterior privado no CT 47001: `/var/backups/caddy/atlas-appgw-pre-fbe15f5-20261118T154727Z/`; Caddyfile SHA-256 `e96708f362ac07cda34545987fd22d14e0ffaf02b98ef036a074a6d9315652f6`; `core.47flare.com.caddy` SHA-256 `d5633df6061fdf537d5a12fb5c55a13a173349c59d8f7ee1b424a0e31ea2abdd`.

Rollback: restaurar o symlink `current` para `atlas-auth-errors-pt-en-433fbb2`; parar e desativar as quatro unidades Gateway; restaurar só o vhost Core do backup acima, validar Caddy e recarregá-lo; remover apenas `inet atlas_application_gateway`; confirmar `/core/health`. Não restaurar as SQLite por cima de alterações posteriores. A release anterior e as releases candidatas ficam preservadas no host.

As bases, configuração privada, certificados e chaves permanecem no armazenamento privado dos CTs; não foram incluídos no Git.
