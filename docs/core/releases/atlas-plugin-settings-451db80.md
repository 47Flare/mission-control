# Atlas — configurações declarativas de plugins

## Publicação DEV

- Intervenção: 2026-11-13, DEV standalone no CT 47000.
- Branch: `feature/atlas-plugin-settings-contract`.
- Commit publicado: `451db80704ed6ae8f6a321886b1a117feb8a71bf`.
- Release anterior preservada: `/opt/47flare-core-standalone/releases/atlas-plugin-standalone-77c6c2f1/app`.
- Release ativa: `/opt/47flare-core-standalone/releases/atlas-plugin-settings-451db80/app`.
- Artefacto privado na release: `/opt/47flare-core-standalone/releases/atlas-plugin-settings-451db80/atlas-plugin-settings-451db80.tar`.
- SHA-256 do artefacto: `ee753953468e4129b26db5c4a2c66e43b4f22ac47882beb473f6f20f36091f67`; o hash coincidiu após transferência para o CT.
- Drop-in dedicado: `/etc/systemd/system/47flare-core-standalone.service.d/zzzzzzzzzzzzzzzzzz-atlas-plugin-settings.conf`.
- A unidade mantém o Gunicorn em `192.168.1.100:18770`, com `--no-control-socket`, utilizador `flarecore` e venv existente. O runtime já tinha `cryptography 50.0.2`; não foram instaladas dependências.

## Backups privados

As cópias SQLite foram feitas através de `Connection.backup()` enquanto a aplicação estava ativa. Cada cópia passou `PRAGMA integrity_check=ok`, está em modo `0600` e permanece fora do Git:

- SQLite operacional: `/opt/47flare-core-standalone/instance/standalone.sqlite3` (identificada pela configuração `standalone.json`). Backup: `/opt/47flare-core-standalone/backups/standalone-before-atlas-plugin-settings-451db80-20261113T150846Z.sqlite3`; SHA-256 `93982b94cbb2a5c6649c203e0348c4e1eff6de5692702e1be7da709ffd8e4d48`.
- Estado do Plugin Manager: `/opt/47flare-core-standalone/instance/plugin-state.sqlite`. Backup: `/opt/47flare-core-standalone/backups/plugin-state-before-atlas-plugin-settings-451db80-20261113T150846Z.sqlite3`; SHA-256 `a9ba981623404390de937d759e31a16395c138b603fe8a95395aecaca6d143e4`.
- Unidade e drop-ins anteriores: `/opt/47flare-core-standalone/backups/systemd-before-atlas-plugin-settings-451db80-20261113T150846Z.tar.gz`; SHA-256 `52dae634fa2b4bebf88ee30e4ab164339c3d31952da9bcf0d9ec9ab62ca4518c`, modo `0600`. O ficheiro de ambiente SMTP não foi incluído.
- `plugin-config.sqlite3` e `plugin-config.key` não existiam antes desta release. O Core criou-os na raiz privada da instância, com modo `0600`; a nova base passou `integrity_check=ok`. Não foi registado o hash da chave.

## Alterações e comportamento

O Core reconhece `configuration_schema`, valida tipos e limites e apresenta um formulário genérico de configurações por plugin no Plugin Manager. A página exige Superadmin, autorização `admin:plugins` e CSRF, e só aparece para fontes ativas. Valores normais e segredos ficam numa SQLite dedicada; segredos são cifrados por AES-GCM e só podem ser lidos pelo plugin dono, através de `context.settings.get_secret()`. O histórico de configuração não guarda valores. Desativar ou remover o plugin torna a vista indisponível, preservando os dados históricos; uma reinstalação não restaura grants.

O plugin Ticker não foi alterado nem instalado nesta intervenção. Para ver **Configurações → Plugins → Ticker**, a próxima release aprovada do Ticker terá de declarar as suas chaves e `configuration_schema`; o Core passa a renderizar e guardar esse formulário sem alterações específicas ao Core. `email_integrations`, `email_templates` e `events` são reconhecidos no manifesto, mas continuam metadata: não há ainda serviço comum de templates/email nem event bus.

## Validação

- `47` testes focados passaram: configuração sintética, manifesto/registry, Plugin Manager, autorização, CSRF, segredo cifrado, leitura namespaced, desativação e composição standalone.
- A suite completa executada com `FLAREBO_LAB=1`: `1091` testes; `2` falhas e `1` erro fora do diff desta entrega. As falhas são a divergência de categorias `tuple`/`list` em `_tool_hub.html` e classificações `not_verified` para `/dashboard/brand.svg` e `/dashboard/superadmin-autofill-guard.js` no inventário G47.
- Após publicação e reinício adicional: Gunicorn ativo e listener `192.168.1.100:18770`; upstream através do CT 47001 devolveu login `200` e Plugin Manager anónimo `401`.
- HTTPS público `https://core.47flare.com/dashboard/login`: `200`; `/dashboard/admin/plugins` sem sessão: `401`.
- A validação do formulário foi feita no cliente HTTP de testes com plugin fictício e dados sintéticos. O separador Chrome disponível mostrava uma página antiga do Dashboard, mas a navegação nova para Plugin Manager devolveu `401`; portanto não foi possível confirmar o formulário autenticado no browser real. O login Superadmin não foi repetido nem houve uso de credenciais.

## Rollback

O código anterior permanece intacto. Para voltar à release anterior, remover apenas o drop-in desta release e reiniciar a unidade:

```sh
rm /etc/systemd/system/47flare-core-standalone.service.d/zzzzzzzzzzzzzzzzzz-atlas-plugin-settings.conf
systemctl daemon-reload
systemctl restart 47flare-core-standalone.service
```

A aplicação regressa ao `WorkingDirectory` anteriormente ativo `atlas-plugin-standalone-77c6c2f1/app`. Não é necessário restaurar a SQLite: esta entrega não migrou a base de clientes; a base de configuração nova pode permanecer privada e é ignorada pela release anterior. Os backups acima ficam disponíveis para reconciliação se necessária.
