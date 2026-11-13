# Relatório — SFTP Manager / validação demo6 DEV

Data: 2026-11-13  Branch: `feature/sftp-manager`  Commit-base desta continuação: `b60a3db`  Commit de preparação: `3c5d02a`

## Alterações da continuação

- Adapter DEV `demo6` explícito e fixo: alojamento, servidor, endpoint, porta, utilizador e paths não vêm do browser. Opera apenas para Superadmin e não consulta stores privadas do Core/Servers Manager.
- Agente aceita apenas o slot preexistente `demo_demo6` no perfil `demo6`; mantém chroot `/srv/47flare-sftp-demo6`, bind mount único de `/var/www/demo6`, grupo `www-data`, umask `0007` e bloqueio de setstat/fsetstat, symlinks e hard links.
- Política OpenSSH é validada antes de o sshd dedicado arrancar. O resultado fica num snapshot root-owned com digest do `sshd_config_sftp_demo6`; o agente não tem root, capabilities nem sudo. O snapshot fica inválido se a configuração mudar.
- As duas units são dedicadas. O CT não suporta namespaces de montagem systemd (`226/NAMESPACE`), por isso foram removidas as diretivas que os exigiam. Permanecem usuário/grupos, `NoNewPrivileges`, capabilities vazias no agente, paths por permissões POSIX, chroot, bind mount e listeners fixos.
- A workstation OpenSSH não suporta o KEX híbrido anunciado por omissão; a unit da porta 2222 anuncia apenas algoritmos compatíveis e seguros. A porta administrativa 22 permaneceu inalterada.

## Atlas DEV

O Plugin Manager carregou a wheel verificada após a validação pelo loader/manifesto oficial. O ecrã apresenta `sftp-manager` como **Installed, Current Disabled, Desired Disabled, Applied Disabled**, versão 0.2.0, features e permissões declaradas. A ativação Superadmin e os settings DEV não foram submetidos ainda.

A loja SQLite própria `/var/lib/47flare-sftp-manager-demo6/access.sqlite3` foi inicializada com `flarecore:flarecore`, modo 0600, pasta 0700. O catálogo privado usa `PluginDistributionSpec`, `port_keys=("sftp-manager",)` e scope de leitura próprio `sftp_access` para confirmar revogações repetidas; o resource plugin continua a usar `context.resources`. As cópias consistentes prévias estão em `/root/sftp-manager-core-backup-20261113`.

## Estado observado no CT47001

- Agente ativo como `sftpagent`; API mTLS `10.50.0.101:9443` responde `reachable=true`, `security_policy_ready=true`. Pedido HTTPS sem certificado cliente foi recusado com alerta TLS `certificate required`.
- Listener SFTP `192.168.1.101:2222`; `ssh-keyscan` desde a workstation obteve `SHA256:r2WGXM8s9aneHp24tj5RRBYxZ+p2jOvWcdHMX6/QMV4`, igual ao fingerprint do adapter.
- `sshd -T`: `AllowUsers demo_demo6`, `AuthenticationMethods publickey`, Ed25519, `PasswordAuthentication no`, `KbdInteractiveAuthentication no`, `ForceCommand internal-sftp`, chroot demo6, `PermitTTY no`, forwarding desativado e `umask 0007`.
- `ssh.service` permanece ativo em `*:22`. Sem alterações a DNS, firewall, vhost, pool PHP-FPM, ownership/mode/ACL do site ou outros alojamentos.
- Ainda não foi criado acesso no Dashboard nem foram transferidos/alterados/eliminados ficheiros do demo6. Autenticação, edição, isolamento SFTP e revogação real continuam pendentes da ativação/configuração do adapter e chave pela UI.

## Retoma e bloqueios verificados em 2026-11-13

- Procedimentos oficiais consultados em `docs/core/PLUGIN_SDK_V1.md`, `docs/core/PLUGIN_LIFECYCLE_V1.md` e `docs/core/PLUGIN_INSTALL_UNINSTALL_V1.md`: a página laboratorial exige identidade Superadmin, autorização Core `admin:plugins` e CSRF. A UI submete a alteração do estado desejado; a aplicação só muda numa composição nova. Não há operação administrativa alternativa documentada que dispense este fluxo.
- A sessão aberta mostra `sftp-manager` Installed, Current/Desired/Applied Disabled. Mantido desativado; nenhuma API interna, store ou base de dados foi alterada para contornar o Plugin Manager.
- SSH da workstation para CT47000 expirou por timeout (`10.50.0.100:22`), pelo que não foi possível confirmar o estado remoto mais recente nesta retoma. O estado anterior observado consta nas secções Atlas/CT47001.
- Como o plugin segue desativado e a conectividade remota não foi restabelecida, não foram criados acessos/chaves nem executados testes OpenSSH reais no demo6. O fluxo funcional permanece incompleto.

## Testes

- `tests.test_sftp_linux_agent` + `tests.test_sftp_manager`: 44/44 passaram localmente com Python 3.12.14 e Flask de `devdata/testdeps`.
- Wheel DEV 0.2.0 SHA-256 atual: `2d2c4ac7bdddc1260509bbf97060d9fac27c17801534353a837da07eb747e548`.
- Validações reais no CT: SQLite do agente inicializada como `sftpagent`, política carregada, mTLS autorizado, rejeição sem certificado, listeners e host-key handshake.
- O harness OpenSSH real está em `tests/linux_integration/test_sftp_demo6_real.py`; upload/download/edição/eliminar, shell/password/forward reais, isolamento por SFTP, modos de ficheiro e revogação não foram executados ainda.

## Servers Manager e dependências

Contrato consultado: Core API 1.1.0, Plugin Contract 1.0 e Resource Registry v1, commit `b4f8953859c07d23e61e5b9ad8b62e03b478a03`. O Plugin Manager aprova apenas source host-owned; o plugin está instalado mas ainda não ativado.

O contrato público disponível não fornece um resolver operacional alojamento→servidor→endpoint SFTP e referência administrativa segura. A integração normal precisa de resolver/composition root host-owned que consuma recursos autorizados, verifique relação e scopes, estado ativo, endpoint/porta, fingerprint pinado, capabilities e referência opaca reconhecida no agente. O adapter temporário cobre só demo6 até esse contrato estar disponível.

## Backups e rollback

- CT47001: `/root/sftp-manager-demo6-backup` (0700) contém cópias da wheel/configs/units anteriores e backups dos ficheiros originais preservados.
- CT47000: `/root/sftp-manager-core-backup-20261113` (0700) contém cópias consistentes das SQLite, `plugins.json` anterior, chave de config e wheel. Não restaurar DBs sobre novas escritas sem reconciliação.
- Rollback detalhado: [sftp-demo6-dev-runbook.md](sftp-demo6-dev-runbook.md). Desativar pelo Plugin Manager, revogar todos os acessos antes da paragem normal, parar só units demo6 e nunca restaurar SQLite antiga sobre escritas mais recentes.

Não foi feito push nem merge.
