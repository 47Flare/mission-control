# Publicação DEV — Core 2.0 Fase A

- Data/hora UTC: 2026-11-12T10:20:21Z (backup; publicação concluída em 2026-11-12).
- Motivo: concluir a fundação modular Core 2.0 e o Plugin Registry.
- Commit de origem: `dcce9ec57788527e72b523384c819da6edfa1fc1`.
- Release anterior: `atlas-orphan-user-recovery-9a8da71`.
- Release candidata/ativa: `atlas-core2-foundation-dcce9ec`.
- Instância: Core standalone DEV no CT 47000; unidade `47flare-core-standalone.service`.
- Migration: Core Admin schema 3 → 5, aditiva.

## Dados preservados e backup

O backup foi feito antes de parar o serviço, com SQLite Online Backup API. Ambos os ficheiros passaram `PRAGMA integrity_check` e estão em armazenamento privado com diretório `0700`; os ficheiros não estão no Git.

Diretório privado: `/var/backups/47flare-core-standalone/atlas-core2-f798af3-before-dcce9ec/`.

| Ficheiro | SHA-256 |
|---|---|
| `standalone.sqlite3.backup` | `be4682fd93374e8cf54a039689a1926f49f1886a3a3ef7354df7d1fbc3c580d4` |
| `plugin-state.sqlite.backup` | `c5c7ff34df7319ec73242ea462622e734f5ab4629961d113ccd17729482b96ae` |

Preservados: SQLite operacional, plugin state, configuração e chave de sessão, ambiente SMTP, release anterior e identidade/membership/credencial da utilizadora já existente. Não foram atribuídas permissões nem enviados convites. A SQLite pós-migration está íntegra, no schema 5. A identidade mantém uma associação a Valentim e Filhos e zero grants Core ativos.

## Configuração operacional identificada

O caminho foi confirmado a partir do `systemd show/cat`, do processo Gunicorn e do WSGI da release efetiva, não por procurar bases semelhantes:

- utilizador `flarecore`, processo Gunicorn;
- `WorkingDirectory=/opt/47flare-core-standalone/releases/atlas-core2-foundation-dcce9ec/app` após publicação;
- bind TCP `192.168.1.100:18770`;
- WSGI lê a configuração standalone em `/opt/47flare-core-standalone/instance/standalone.json`, que identifica `standalone.sqlite3`;
- base operacional: `/opt/47flare-core-standalone/instance/standalone.sqlite3`;
- estado da firewall dedicada: ativa.

O drop-in da publicação é `/etc/systemd/system/47flare-core-standalone.service.d/zzzzzzzzz-atlas-core2-foundation.conf`. Os drop-ins anteriores não foram alterados. Os procedimentos completos de identificação estão em [CORE2-FOUNDATION.md](../CORE2-FOUNDATION.md).

## Validação

- `compileall` da release: aprovado (cache temporária fora do diretório imutável).
- Testes focados da candidata: 104 aprovados.
- Suite geral: 1062 executados, 17 ignorados; uma falha G47 de paridade preexistente para `/dashboard/brand.svg` e `/dashboard/superadmin-autofill-guard.js` (`not_verified`), não atribuída a esta candidata.
- Serviço standalone e firewall: ativos; processo executa como `flarecore`.
- Listener observado: Gunicorn em `192.168.1.100:18770`.
- HTTPS com validação TLS normal: `/dashboard/login` e `/dashboard/client/login` respondem 200.
- Rotas administrativas sem sessão respondem 401 pelo Gunicorn. A tentativa não tinha cookie de autenticação; nenhuma sessão foi criada ou contornada.
- `PRAGMA integrity_check`: `ok`; schema `5`.
- Identidade e associação existentes confirmadas após restart; zero grants ativos.
- Caddy, BO antigo, rede e outros CTs não foram alterados.

Não se testou uma sessão de Superadmin ou cliente porque não foram usados credenciais reais. Os testes automatizados de autenticação passaram; a confirmação de uma sessão interativa real fica pendente de login pelo proprietário.

## Rollback

Release compatível preparada em `/opt/47flare-core-standalone/releases/atlas-core2-rollback-9a8da71-compatible/app`. Mantém o código anterior e aceita schema 3–5. Para reverter a aplicação sem perder schema v5, alterar apenas o `WorkingDirectory` no drop-in `zzzzzzzzz-atlas-core2-foundation.conf` para esse caminho, executar `systemctl daemon-reload` e reiniciar apenas `47flare-core-standalone.service`; validar listener e HTTPS. A release anterior original permanece intacta.

Não restaurar o backup SQLite sobre escritas pós-publicação. A restauração do backup de schema 3 só é apropriada antes de novas escritas ou após reconciliação explícita.

## GitHub

Remote: `https://github.com/47Flare/mission-control.git`; branch local: `feature/atlas-core-2-foundation`. A consulta read-only `git ls-remote --heads origin feature/atlas-core-2-foundation` falhou antes da publicação e voltou a falhar depois: o credential helper `manager` chama `gh auth git-credential get`, cujo processo filho falha com `NtCreateDirectoryObject ... 0xC0000022`; Git termina com `could not read Username`. Nenhum token foi impresso, criado ou alterado; não houve push/force-push. Os commits locais foram preservados.
