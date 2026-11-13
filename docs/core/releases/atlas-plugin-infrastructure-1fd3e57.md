# Infraestrutura operacional partilhada — release DEV

Data: 2026-11-13  
Branch: `feature/atlas-plugin-infrastructure`  
Commit instalado: `1fd3e57`  
Release ativa no CT 47000: `atlas-plugin-infrastructure-1fd3e57`  
URL: <https://core.47flare.com>

## Publicação

- Serviço Core: `47flare-core-standalone.service`, utilizador/grupo `flarecore`, upstream existente `192.168.1.100:18770`.
- Serviço de tarefas: `47flare-core-plugin-worker.service`, separado do Gunicorn, enabled e active. `PartOf` faz acompanhar reinícios do Core; um lock exclusivo impede segundo worker.
- `WorkingDirectory` de ambos: `/opt/47flare-core-standalone/releases/atlas-plugin-infrastructure-1fd3e57/app`.
- Arquivo: `/opt/47flare-core-standalone/releases/atlas-plugin-infrastructure-1fd3e57/atlas-plugin-infrastructure-1fd3e57.tar`.
- SHA-256 do arquivo: `6caea4c3606da242ffc630f4e1d2064ba664145678adf587d4e701cf43fc8f16`.
- Release anterior preservada: `atlas-admin-plugin-contracts-2870073`; as releases intermédias desta intervenção também ficaram intactas.
- Não houve migration da SQLite administrativa, alteração da rede, proxy/Caddy, ambiente SMTP ou catálogo privado de plugins.

## Backup privado e integridade

Backup anterior à publicação, fora do Git, modo privado:

`/opt/47flare-core-standalone/backups/20261113T201412Z-atlas-plugin-infrastructure-d53ff85/`

As bases foram copiadas através da API SQLite Backup e verificadas com `PRAGMA integrity_check=ok`. SHA-256:

| Ficheiro privado | SHA-256 |
|---|---|
| `standalone.sqlite3.backup` | `b98a823f57a4ac66067451924bfa35af3c446a6f5bdca7b447d3b1944118920b` |
| `plugin-state.sqlite.backup` | `f08e29bed889d3b65a95d0539ecfa7c5e560e11a26bb615f6b9c275396700e77` |
| `resource-registry.sqlite3.backup` | `06a9c61a92eb825fdbbcdf72dc4c8bf93feb68892defa6ed0e2ec10e4affce57` |
| `plugin-config.sqlite3.backup` | `d5529e8ae3b058e1db38ac8df6f7f11393cce5e9891852e3547be209d202136c` |
| `plugin-events.sqlite3.backup` | `f3b572050b4fef3beaaaab65cf8d76e8fb3e50862a0469b2f2a6c4afb7929520` |
| `plugin-scheduler.sqlite3.backup` | `aaeb33afae20bf7b73fa6d92b30d5ed42d3354fece7309d3c09ca2518fcd2c81` |
| `systemd-before.tar.gz` | `ecd73177dddba573895388c364fd8dd010f674bef3be71992a93c1773ff887d5` |

O manifesto privado também preserva os hashes de `standalone.json`, `plugins.json` e da chave de configuração. A chave e as cópias operacionais permanecem privadas; os seus valores não são registados neste documento.

## Contratos entregues

- **Storage isolado:** uma SQLite privada por plugin, transações, migrações contíguas atómicas via `PRAGMA user_version`, e cópia consistente/validação/hash no provider host. O plugin não recebe provider global nem consegue abrir dados de outro plugin.
- **Account Directory:** listagem mínima de contas ativas apenas para Superadmin com `admin:accounts:view`; cliente só resolve a conta selecionada e a autorização é reavaliada em cada chamada. Não há enumeração de clientes por plugin.
- **Resource Registry:** relações entre providers já estavam implementadas/publicadas. A cobertura exercita `domainer.domain.hosted_on → hosting` de outro provider, preservando ownership, conta, serviços ativos e autorização independente; a relação não concede acesso ao alvo.
- **Periodic tasks:** manifesto validado, registo exato dos callbacks declarados, estado SQLite, claim/leader atómico, sem sobreposição, retries com backoff, recuperação e timeout que termina o processo filho Linux. A unidade isolada está instalada; o catálogo atual não declara tarefas periódicas, pelo que há zero tarefas ativas. Nenhum código Domainer foi alterado.
- **Eventos:** publisher scoped por plugin/evento, sessão cliente, contexto derivado, autorização revalidada, payload limitado e sem nomes de campos de segredos, outbox persistente e idempotente. O provider e a SQLite estão criados no standalone; nenhum plugin recebeu ainda `core.events` na allowlist privada.

## Validação

- Suíte completa local no commit `1fd3e57`: **1.133 testes OK; 18 skipped**.
- Teste real Linux no CT: composição standalone como `flarecore`; timeout de um segundo terminou um callback sintético que tentava dormir três segundos.
- Teste de lifecycle no CT: reiniciar o Core também reiniciou o worker; ambos regressaram `active`, com novos PIDs e `ExecMainStatus=0`. Worker enabled para arranque após reboot.
- Catálogo lido sem importar/instanciar plugins: zero sources com tarefas periódicas; o worker permanece idle sem compor uma segunda instância do Dashboard.
- HTTPS público com validação TLS: `/dashboard/login` **200**, `/core/health` **200** e `/dashboard/admin/core` sem sessão **401**.
- Listener confirmado em `192.168.1.100:18770`.
- Integridade das SQLite novas: `plugin-events.sqlite3` e `plugin-scheduler.sqlite3` = `ok`.
- Sem sessão Superadmin, por isso esta publicação não afirma uma validação autenticada de páginas administrativas ou de plugins.

## Limites restantes

- Não existe ainda dispatcher contínuo nem consumidor de eventos; publicação fica pendente até um consumidor host aprovado a processar. O retry do outbox é exercitado em teste, mas entrega assíncrona no DEV não foi demonstrada.
- Não existe resolução de destinatários nem gestão de preferências; envio comum de notificações email não está disponível. `email_templates` continua metadata. Push Android/iOS continua indisponível.
- Para usar storage, account directory ou `core.events`, cada plugin necessita de aprovação explícita do host (`PluginSource.port_keys`/catálogo privado). Nenhum plugin especializado foi alterado ou instalado nesta missão.
- A suite e smoke tests não utilizam Stalwart, OpenAI nem clientes reais; nenhuma mensagem foi enviada.
- Foi observado um arranque transitório anterior com `PluginFatalError: menu policy does not match manifest for sftp-manager`; o Gunicorn recuperou automaticamente e o restart posterior passou. O plugin/catálogo SFTP não foi alterado. O serviço ficou ativo, mas essa divergência de manifesto deve ser revista pelo respetivo owner antes de nova atualização do SFTP Manager.

## Rollback

Parar/remover apenas o worker desta entrega e os três drop-ins Atlas desta missão. Não restaurar a SQLite administrativa, que não foi migrada:

```sh
systemctl stop 47flare-core-plugin-worker.service
systemctl disable 47flare-core-plugin-worker.service
rm /etc/systemd/system/47flare-core-plugin-worker.service
dropins=/etc/systemd/system/47flare-core-standalone.service.d
for release in 1fd3e57 2aaf011 d53ff85; do
  file=$(find "$dropins" -maxdepth 1 -type f -name "*-atlas-plugin-infrastructure-$release.conf" -print)
  test "$(printf '%s\n' "$file" | wc -l)" -eq 1
  rm -- "$file"
done
systemctl daemon-reload
systemctl restart 47flare-core-standalone.service
```

O `WorkingDirectory` anterior voltará a ser `atlas-admin-plugin-contracts-2870073`. As duas SQLite específicas do novo serviço podem permanecer no `instance/`; o código anterior não as utiliza.

