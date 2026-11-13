# Runbook — SFTP Manager no demo6 DEV

Data: 2026-11-13. Âmbito autorizado: Core DEV CT47000 e somente alojamento demo6 no CT47001. Sem DNS público, alterações de firewall, SSH administrativo ou outros alojamentos.

## Contratos e adapter

Core API 1.1.0, Plugin Contract 1.0, Resource Registry v1 conforme `feature/atlas-resource-registry` commit `b4f8953859c07d23e61e5b9ad8b62e03b478a03`. Distribuição `47flare-sftp-manager==0.2.2`, entry point `sftp-manager = sftp_manager:create_plugin`; o standalone aprova um `PluginDistributionSpec` verificado, `port_keys=("sftp-manager",)` e scope `resource_read_types=("sftp_access",)` para confirmar invalidações repetidas.

A wheel `0.2.2` substitui as candidatas iniciais. Corrige `Blueprint.root_path` para o loader verificado e alinha a permissão do item de menu com o manifesto. Foi instalada e a composição aparece ativa. As settings do adapter ainda estão por guardar.

Servers Manager ainda não fornece resolver operacional alojamento→servidor→endpoint/host key/referência administrativa. O adapter DEV é desligado por omissão e limitado em código a `demo6`, `sharedhost-demo6-dev`, `demo6-dev`, `192.168.1.101:2222` e UID existente `demo_demo6`. Só Superadmin; não dá acesso a cliente nem cria grants. A conta DEV de teste configurada no adapter é usada como owner da referência Registry. A integração permanente requer DTO/resolver host-owned com os scopes autorizados, sem ler bases privadas dos plugins.

## Destino confirmado

- CT47001 `sharedhost`: `/var/www/demo6`, owner `demo_demo6` UID 984, group `www-data` GID 33, modo `2750`; pool PHP-FPM e vhost Nginx próprios. Foram confirmados antes da alteração; não se alteraram owner, mode, ACL, pool ou vhost.
- Jail: `/srv/47flare-sftp-demo6`, root-owned 0755; bind mount único de `/var/www/demo6` em `/srv/47flare-sftp-demo6/site`, mantendo owner/mode originais.
- Listener: `192.168.1.101:2222`, host key Ed25519 dedicada. Fingerprint `SHA256:r2WGXM8s9aneHp24tj5RRBYxZ+p2jOvWcdHMX6/QMV4`, confirmado por `ssh-keyscan` da workstation.
- API agente mTLS: `https://10.50.0.101:9443`; não é endpoint SFTP.
- SSH administrativo existente: `ssh.service`, `*:22`, sem alteração.

## Preparação no CT47001

- Utilizadores técnicos `sftpagent` e `sftpkeys`, sem login interativo; `demo_demo6` é o utilizador de site preexistente, sem desbloqueio de password nem alteração de shell/home/UID/GID.
- Agent DB `/var/lib/47flare-sftp-manager-demo6/agent.sqlite3` pertence a `sftpagent`; authorized keys em subpasta `sftpagent:sftpkeys`, 2750, ficheiros atómicos 0640.
- CA mTLS e chave do servidor em `/etc/47flare-sftp-manager-demo6`; as chaves privadas não estão no repositório.
- `/etc/ssh/sshd_config_sftp_demo6` e units `47flare-sftp-demo6-sshd.service` / `47flare-sftp-demo6-agent.service` são dedicadas.
- A unit sshd executa `/usr/local/libexec/47flare-sftp-demo6-policy-marker`, que valida `sshd -T` e escreve snapshot root-owned em `/run/sshd/47flare-sftp-demo6-policy.txt` com hash da config. O agente é `sftpagent`, `NoNewPrivileges=yes`, sem capabilities e sem sudo; configuração diferente invalida o snapshot.
- Este CT não suporta namespace de mount systemd; removemos apenas as diretivas que falhavam nas duas units dedicadas. Não alterar a unit global `ssh.service`.
- `internal-sftp` força cwd `/site`, `umask 0007` e bloqueia `setstat`, `fsetstat`, symlink e hardlink. Novos ficheiros devem ser owner `demo_demo6`, group `www-data`, sem permissões para outros. Inspecionar modos depois do teste real.

## Configuração que falta no Dashboard

O plugin está ativo no Plugin Manager (v0.2.2). A página oficial Plugin Settings é `/dashboard/admin/plugins/sftp-manager/settings`. O formulário DEV preparado ainda não foi submetido. Guardar apenas:

- `sftp-manager.dev_demo6_enabled`: `true`.
- `sftp-manager.dev_demo6_account_id`: `acc_7258c0d64b0f4b2a8350322daff484cf`, conta DEV sintética `Atlas Admin Audit Account 20261113`. Isto não dá acesso à conta a clientes.
- `sftp-manager.dev_demo6_host_key_fingerprint`: `SHA256:r2WGXM8s9aneHp24tj5RRBYxZ+p2jOvWcdHMX6/QMV4`.

A rota `/sftp-manager/` está montada, mas enquanto a setting permanecer desligada devolve `integration_not_configured`. Depois de guardar, deve listar somente demo6 para Superadmin. O endpoint de estado está em `/sftp-manager/admin/<account_id>/demo6/agent`; deve indicar `reachable: true`.

## Teste OpenSSH real

O par Ed25519 de teste já foi criado localmente em `devdata` (privada permanece local); importar apenas o `.pub` no Dashboard quando o adapter estiver ativo. Criar o acesso e confirmar host `192.168.1.101`, port `2222`, user `demo_demo6` e fingerprint acima.

Executar o harness sem introduzir a private key em logs:

```powershell
$python = 'C:\Users\Montas\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe'
$env:SFTP_DEMO6_REAL_ENABLE = '1'
$env:SFTP_DEMO6_REAL_KEY = '<caminho local da chave privada>'
$env:SFTP_DEMO6_REAL_KNOWN_HOSTS = '<caminho local do known_hosts pinado>'
$env:PYTHONPATH = "$PWD;$PWD\tests;$PWD\devdata\testdeps"
& $python -m unittest tests.linux_integration.test_sftp_demo6_real -v
```

O harness cria somente nomes `sftp-demo6-e2e-*.txt` aleatórios no demo6 e remove-os após transferir, editar, descarregar e validar. Abrange paths/chroot, modo do ficheiro e password/shell/forwarding. Executar com chave ativa; revogar depois no Dashboard; executar de novo com `SFTP_DEMO6_REAL_EXPECT_REVOKED=1` e confirmar que OpenSSH recusa a chave revogada. Se o teste for interrompido, listar e remover só o prefixo único dentro de `/var/www/demo6`.

## Backups e rollback

- CT47001: `/root/sftp-manager-demo6-backup`, modo 0700, com cópias de configurações/units/packages antes da missão. Nenhum backup contém conteúdo do site; não alterámos ficheiros do site.
- CT47000: `/root/sftp-manager-core-backup-20261113`, modo 0700, com cópias consistentes das SQLite, `plugins.json` anterior, chave de configuração e wheels. Não repor bases após novas escritas sem reconciliação.

Rollback de emergência fecha só o endpoint SFTP demo6:

```sh
systemctl stop 47flare-sftp-demo6-agent.service
systemctl stop 47flare-sftp-demo6-sshd.service
```

Isto não pára nem reinicia `ssh.service`. Em rollback normal, revogar todos os acessos no Dashboard antes da desativação, desativar pelo Plugin Manager e reiniciar só `47flare-core-standalone.service`; confirmar health/login e desaparecimento da navegação SFTP. Depois parar/desativar apenas as duas units demo6. Remover apenas configs/units/exec marker e bind mount que esta missão criou; manter `/etc/ssh/sshd_config`, host keys administrativas, firewall, DNS, vhosts, pools e outros alojamentos intocados. Preservar agent DB, histórico de chaves revogadas, certificados e backups até reconciliação/retenção autorizada.

Se o Core deixar de compor, repor `/root/sftp-manager-core-backup-20261113/plugins.json.pre-install` e reiniciar apenas o standalone depois de conferir a cópia. A instalação é nova, não existe wheel anterior do plugin para recuperar; os backups guardam a wheel aprovada. Não restaurar SQLite sobre dados posteriores. Procedimento oficial da instância: `PLUGIN_INSTALL_UNINSTALL_V1.md` na release Atlas standalone em CT47000.
