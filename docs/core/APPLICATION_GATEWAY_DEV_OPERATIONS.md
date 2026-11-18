# Application Gateway v1 — operação no Atlas DEV

Esta nota documenta o deployment host-owned do Application Gateway v1 no CT 47000. O contrato de autorização permanece em [`APPLICATION_GATEWAY_AUTHORIZATION_V1.md`](APPLICATION_GATEWAY_AUTHORIZATION_V1.md).

## Topologia e rota

```text
Browser --HTTPS--> Caddy / CT 47001
  /application-gateway/demo/* --mTLS + CA verificada--> 10.50.0.100:18773
  restantes rotas ------------------------------------------------------> Core 192.168.1.100:18770

Gateway proxy / CT 47000 --mTLS + CA e fingerprint--> 10.50.0.100:18771 (Core authorization host)
Gateway proxy / CT 47000 --loopback--> 127.0.0.1:18774 (upstream sintético, GET/HEAD)
```

O caminho HTTP da demonstração é `https://core.47flare.com/application-gateway/demo/`. O recurso e target usados para a prova são selecionados pela configuração privada host-owned; o upstream é estático, não encaminha para Maily, Stalwart, SQL Manager, phpMyAdmin ou MariaDB. A associação à política é validada pelo Core contra um manifesto aprovado e o Resource Registry. A demonstração não acrescenta botão nem altera o código de um plugin.

## Serviços e fronteiras

- `47flare-application-gateway-host.service`: API do Core em `10.50.0.100:18771`, certificado cliente obrigatório e fingerprint Gateway allowlisted. Reinicia juntamente com o serviço standalone para acompanhar a release ativa. O certificado, a chave e a CA do host ficam em `/etc/47flare-application-gateway-host/`, diretório dedicado `flarecore` (0700); não reutilizar diretórios de configuração root-only.
- `47flare-application-gateway-proxy.service`: proxy fixo em `10.50.0.100:18773`, com mTLS de entrada para o certificado do Caddy e mTLS de saída para o host API.
- `atlas-application-gateway-upstream.service`: upstream estático em `127.0.0.1:18774`, utilizador dinâmico sem privilégios e sem logs de paths ou query strings.
- `atlas-application-gateway-firewall.service`: mantém uma tabela nftables própria. Só o Edge `10.50.0.101` alcança o listener proxy; só o Gateway alcança o upstream sintético. Não altera tabelas partilhadas.
- O vhost `core.47flare.com` encaminha somente `/application-gateway/demo*` para o listener TLS privado. Caddy valida a CA privada e apresenta um certificado cliente autorizado. As restantes rotas/vhosts mantêm a configuração anterior.

O Core usa `/opt/47flare-core-standalone/instance/application-gateway.json` (0600, flarecore). A configuração do processo proxy fica em `/etc/47flare-application-gateway/application-gateway-proxy.json` (0600, flaregateway). Certificados e chaves residem em diretórios privados fora do Git; chaves privadas têm modo 0600. O host API usa `/etc/47flare-application-gateway-host/` para os seus certificados por causa das permissões root-only do diretório geral de configuração standalone. `application-gateway.sqlite3` guarda bindings, handoffs, nonces e auditoria do Gateway sem tokens de browser.

## Contrato consumido por plugins

Uma ação de plugin submete o formulário Core com CSRF para:

```text
POST /dashboard/application-gateway/launch/<target_id>
```

Campos: `account_id` e `resource_id`. O Core deriva o utilizador e a sessão; valida membership, conta, serviço ativo, estado do plugin, grant/pacote, tipo e estado do recurso. O host seleciona target, origem externa, rota, certificado e upstream. O Gateway não aceita credenciais SQL, host, porta ou URL enviados pelo plugin/browser. Os endpoints mTLS `/application-gateway/v1/exchange` e `/application-gateway/v1/authorize` são exclusivamente internos; plugins não os chamam diretamente.

O Gateway revalida a autorização em cada pedido. Logout, troca de conta, mudança de sessão, revogação de grant, serviço ou recurso bloqueiam os pedidos seguintes. Uma operação já iniciada no upstream não é cancelada. Mudar uma política requer config host-owned, certificados/ACL do upstream e validação antes de ativar o target.

## Validação operacional

Executar no ambiente DEV:

1. `systemctl is-active` para as quatro unidades e confirmar cada listener em `ss -ltnp`.
2. `curl --cacert <edge-ca.pem> --cert <edge-client.pem> --key <edge-client.key> https://10.50.0.100:18773/application-gateway/demo/health` a partir do Edge. Nunca usar `-k`.
3. Aceder publicamente a `/application-gateway/demo/health` e confirmar HTTPS válido e HTTP 200 do health não sensível.
4. Aceder a `/application-gateway/demo/` sem handoff. Esperar `401`/`403`; nenhum pedido deve chegar ao upstream.
5. Sem certificado cliente, confirmar falha TLS no listener 18773. Um certificado de outra impressão aprovada pela mesma CA não pode alcançar as rotas.
6. Sem certificado de cliente Gateway, o listener mTLS 18771 não deve completar o handshake. Com certificado válido mas pedido inexistente/replay, esperar recusa, sem encaminhamento.
7. Confirmar que pedidos para serviço, plugin, conta, sessão, grant ou recurso revogados são negados no pedido seguinte.
8. Como uma sessão Core autenticada real, submeter o formulário CSRF de launch para um target e recurso ativos, confirmar o upstream sintético e invalidar pelo logout. Não extrair cookies nem criar sessões artificialmente.
9. A partir de um UID diferente do Gateway, tentar conectar a `127.0.0.1:18774`; a firewall local deve recusar. Da Internet/LAN, a porta 18774 não existe como listener externo.
10. Parar temporariamente o upstream, proxy ou host API um de cada vez em teste controlado: Gateway devolve `502` para upstream indisponível e `503` para Core indisponível, sem fallback. Repor a unidade após a prova.

### Release DEV `atlas-application-gateway-v1-91cb40b`

Validada em 18-11-2026 no CT 47000 e CT 47001:

- `/core/health` público HTTPS: 200; `/application-gateway/demo/health`: 200; `/application-gateway/demo/` sem handoff: 401.
- O listener de autorização e o proxy estão em `10.50.0.100:18771` e `10.50.0.100:18773`; o upstream sintético só escuta em `127.0.0.1:18774`.
- O Edge com certificado cliente aprovado obteve 200 do proxy; sem certificado o handshake foi recusado. O host API com mTLS válido respondeu 400 ao JSON incompleto; sem certificado o handshake foi recusado.
- O UID `flarecore` não alcançou o upstream. O Edge também não alcançou `10.50.0.100:18774`; apenas o UID `flaregateway` chegou ao upstream sintético.
- As quatro unidades dedicadas (firewall nftables, upstream, host API e proxy) ficaram ativas após restart do Core. A firewall usa a tabela isolada `inet atlas_application_gateway`.
- 41 testes focados passaram, cobrindo mTLS, handoff, autorização por pedido, expiração, replay, revogação, isolamento, CSRF, falha de upstream/Core, composição e jornada de cliente. `caddy validate` passou antes do reload.
- A demonstração utiliza apenas um upstream estático GET/HEAD. Não integra SQL Manager nem phpMyAdmin; não existe ainda botão de lançamento em plugin. Sem handoff, a rota protegida mantém a recusa 401.

O primeiro arranque identificou permissões root-only no caminho TLS do host; a unidade foi corrigida para certificados em `/etc/47flare-application-gateway-host/` (0700, `flarecore`). O primeiro pedido à rota dinâmica revelou que o wrapper mTLS descartava parâmetros de rota Flask; a correção passou a encaminhar `*args/**kwargs` e ficou coberta por regressão.

Os testes automatizados `tests.test_application_gateway` exercitam handoff, CSRF, cookies, path base, authorization-per-request, revogação, expiração, replay, conta/recurso errado, falha do Core/upstream e mTLS. O deployment sintético não valida a integração phpMyAdmin nem a autorização de um plugin real cliente sem a ação de launch correspondente.

## Backup e rollback

Antes de cada publicação, guardar em armazenamento privado: SQLite operacional por Online Backup API, `resource-registry.sqlite3`, `plugin-state.sqlite`, configuração host-owned, certificados/segredos, unidades Systemd e o ficheiro isolado do vhost Caddy. Registar hashes no manifesto privado da intervenção; nunca guardar SQLite, chaves, sessão, fingerprint de identidade ou dados pessoais no Git.

Para rollback, parar as três unidades Gateway/upstream; restaurar apenas o ficheiro anterior do vhost Caddy, validar `caddy validate` e recarregar Caddy; repor a release Core e drop-in anteriores se mudados; parar os serviços novos e desativá-los; remover somente a tabela nftables `inet atlas_application_gateway`; validar `https://core.47flare.com/core/health`. Não restaurar a SQLite operacional sobre escritas posteriores. A release Core anterior permanece imutável. A evidência e hashes desta publicação estão em [`releases/atlas-application-gateway-v1-91cb40b.md`](releases/atlas-application-gateway-v1-91cb40b.md).

O processo de ativação usa os templates em `deploy/standalone/47flare-application-gateway-host.service`, `47flare-application-gateway-proxy.service`, `atlas-application-gateway-upstream.service`, `atlas-application-gateway-firewall.service` e `atlas-application-gateway.nft`. O upstream sintético está descrito em `deploy/standalone/application_gateway_synthetic_upstream.py`.

### Extensão DEV `application-gateway-authorization/1.1.0`

A extensão host-side 1.1.0 está publicada na release `atlas-gateway-signon-60c6a10`, commit `60c6a1073d833ff84b931bf03d87485671b762dc`. O target e o upstream mantêm-se no demo sintético da release v1; não foi alterada configuração Caddy, firewall, certificados, plugin, broker ou target SQL. O serviço host aceita configuração legada sem `brokers`; uma política que declare broker só arranca quando o certificado e o hook síncrono de revogação estiverem aprovados e ligados.

O backup pré-publicação e a validação estão em [`releases/atlas-gateway-signon-60c6a10.md`](releases/atlas-gateway-signon-60c6a10.md). A release anterior permanece disponível pelo link `current-rollback-atlas-gateway-signon-60c6a10`. Para rollback de código, repor atomicamente `/opt/47flare-core-standalone/current` para `atlas-application-gateway-v1-91cb40b` e reiniciar apenas `47flare-core-standalone.service` e `47flare-application-gateway-proxy.service`; manter a SQLite atual, pois o esquema novo é aditivo e compatível com a tabela v1.0. Não restaurar o backup sobre atividade posterior.
