# Registo de atualização: destino POST da administração Core

- Data/hora (UTC): 2026-11-11 17:15
- Motivo: corrigir o formulário de criação/gestão de contas, que submetia para a rota GET da secção e devolvia HTTP 405.
- Commit de origem da release: `6fef25d06369a9a6575a4b70fc03188478b6f875`
- Release anterior: `/opt/47flare-core-standalone/releases/atlas-dock-superadmins-54e6c43-v4/app`
- Release candidata: `/opt/47flare-core-standalone/releases/atlas-account-form-6fef25d/app`
- Publicação: instalada em 2026-11-11 17:17 UTC; unidade `47flare-core-standalone.service` reiniciada para esta release.
- Ficheiros alterados: `templates/core_administration.html`; teste de rota em `tests/test_core_administration.py`.
- Dados/configuração preservados: SQLite operacional, restantes ficheiros da release anterior e drop-ins systemd. A candidata altera apenas destinos `action` dos formulários Core.
- Backup privado (não versionado): `/opt/47flare-core-standalone/backups/atlas-account-form-20261111T1715Z/standalone.sqlite3`
- SHA-256 SQLite: `acfce58b60e1cd074ecdd295e85961bdac7b166d4a24fb4f0568f948d56f72a6`
- Integridade do snapshot: `PRAGMA integrity_check = ok`; criado com a API de backup online SQLite.
- Configuração systemd privada preservada em `.../backups/atlas-account-form-20261111T1715Z/systemd-dropins/`.
- Operações já funcionais antes da correção: autenticação Superadmin, carregamento da administração Core, consulta/listagem de contas e validação CSRF/autorização na rota de mutação.
- Validação da candidata: criação sintética em SQLite isolada, listagem após POST, erro de validação renderizado; 25 testes relevantes passaram.
- Validação operacional: HTTPS real abriu `/dashboard/admin/core/accounts` no Chrome com a página de administração e a listagem visíveis; a instância manteve-se na release candidata após reinício. A conta solicitada não foi criada; a consulta read-only anterior à publicação encontrou zero registos com esse nome.
- Limite dos registos: o Gunicorn descarta access logs (`/dev/null`); o journal regista arranque/worker, não cada pedido HTTP.

## Recuperação

A release anterior permanece imutável. Para reverter a candidata, remover somente o drop-in desta atualização e reiniciar a unidade standalone:

```sh
rm /etc/systemd/system/47flare-core-standalone.service.d/zzzzzz-atlas-account-form.conf
systemctl daemon-reload
systemctl restart 47flare-core-standalone.service
```

Não restaurar o snapshot SQLite como parte do rollback normal: esta correção não altera o esquema nem os dados. O snapshot é mantido para recuperação administrativa caso venha a ser necessária.
