# Relatório — SFTP Manager / validação demo6 DEV

Data: 2026-11-13  Branch: `feature/sftp-manager`  Commit-base desta continuação: `b60a3db`  Commit de preparação: `3c5d02a`

## Alterações da continuação

- Adapter DEV `demo6` explícito e fixo: alojamento, servidor, endpoint, porta, utilizador e paths não vêm do browser. Opera apenas para Superadmin e não consulta stores privadas do Core/Servers Manager.
- Agente aceita apenas o slot preexistente `demo_demo6` no perfil `demo6`; mantém chroot `/srv/47flare-sftp-demo6`, bind mount único de `/var/www/demo6`, grupo `www-data`, umask `0007` e bloqueio de setstat/fsetstat, symlinks e hard links.
- Política OpenSSH é validada antes de o sshd dedicado arrancar. O resultado fica num snapshot root-owned com digest do `sshd_config_sftp_demo6`; o agente não tem root, capabilities nem sudo. O snapshot fica inválido se a configuração mudar.
- As duas units são dedicadas. O CT não suporta namespaces de montagem systemd (`226/NAMESPACE`), por isso foram removidas as diretivas que os exigiam. Permanecem usuário/grupos, `NoNewPrivileges`, capabilities vazias no agente, paths por permissões POSIX, chroot, bind mount e listeners fixos.
- A workstation OpenSSH não suporta o KEX híbrido anunciado por omissão; a unit da porta 2222 anuncia apenas algoritmos compatíveis e seguros. A porta administrativa 22 permaneceu inalterada.

## Atlas DEV

Depois de corrigir as incompatibilidades descritas abaixo, o Plugin Manager apresenta `sftp-manager` como **Installed, Current Active, Desired Active, Applied Active**, versão 0.2.2. A rota está montada. As settings do adapter continuam sem submissão e a rota responde `integration_not_configured` até o adapter demo6 ser habilitado no Plugin Settings.

A loja SQLite própria `/var/lib/47flare-sftp-manager-demo6/access.sqlite3` foi inicializada com `flarecore:flarecore`, modo 0600, pasta 0700. O catálogo privado usa `PluginDistributionSpec`, `port_keys=("sftp-manager",)` e scope de leitura próprio `sftp_access` para confirmar revogações repetidas; o resource plugin continua a usar `context.resources`. As cópias consistentes prévias estão em `/root/sftp-manager-core-backup-20261113`.

## Estado observado no CT47001

- Agente ativo como `sftpagent`; API mTLS `10.50.0.101:9443` responde `reachable=true`, `security_policy_ready=true`. Pedido HTTPS sem certificado cliente foi recusado com alerta TLS `certificate required`.
- Listener SFTP `192.168.1.101:2222`; `ssh-keyscan` desde a workstation obteve `SHA256:r2WGXM8s9aneHp24tj5RRBYxZ+p2jOvWcdHMX6/QMV4`, igual ao fingerprint do adapter.
- `sshd -T`: `AllowUsers demo_demo6`, `AuthenticationMethods publickey`, Ed25519, `PasswordAuthentication no`, `KbdInteractiveAuthentication no`, `ForceCommand internal-sftp`, chroot demo6, `PermitTTY no`, forwarding desativado e `umask 0007`.
- `ssh.service` permanece ativo em `*:22`. Sem alterações a DNS, firewall, vhost, pool PHP-FPM, ownership/mode/ACL do site ou outros alojamentos.
- A workstation confirmou o host key Ed25519 pinado. Uma tentativa real OpenSSH só com password termina com `Permission denied (publickey)`, exit 255. A chave Ed25519 de teste foi criada localmente em `devdata`; apenas a chave pública deverá ser submetida. Ainda não foi instalada no servidor nem foram alterados ficheiros do site.

## Retoma e diagnóstico de ativação em 2026-11-13

- Procedimentos oficiais consultados em `docs/core/PLUGIN_SDK_V1.md`, `docs/core/PLUGIN_LIFECYCLE_V1.md` e `docs/core/PLUGIN_INSTALL_UNINSTALL_V1.md`: a página laboratorial exige identidade Superadmin, autorização Core `admin:plugins` e CSRF. A UI submete a alteração do estado desejado; a aplicação só muda numa composição nova. Não há operação administrativa alternativa documentada que dispense este fluxo.
- O pedido Superadmin foi registado às `2026-11-13T20:10:06Z` como ação `enable`, estado desejado `1`, revisão `1`; logo, CSRF, autorização e persistência tiveram sucesso. A tentativa de boot anterior, às 19:38, falhou com `an approved plugin distribution is unavailable or invalid`; o serviço ficou saudável numa composição anterior ao pedido.
- Após restart autorizado às 20:14, a composição aplicou revisão 1, mas o plugin ficou `failed`; estado persistido: evento `failed`, `applied_enabled=0`, erro `plugin_not_enabled`. O manager mostrou `initialization_failed`; Core e `core2-reference` continuaram ativos.
- Reproduzi a composição num processo de diagnóstico read-only com a mesma wheel/SDK do CT47000 e serviços falsos. A exceção exata foi `RuntimeError: No root path can be found for the provided module 'sftp_manager.plugin'`. O loader verificado executa a origem RECORD do módulo mas o import hook não preenche `__file__`, pelo que Flask não consegue inferir a raiz de `templates`/`static`.
- A wheel `0.2.1` corrigiu `Blueprint.root_path` via `__spec__.origin`, mas ao compor a release atual do Core revelou a validação do manifesto: `PluginFatalError: menu policy does not match manifest for sftp-manager`. O menu declarava `core:authenticated`, incompatível com `sftp-manager:view` em `manifest.json`; o serviço teve restart automático por falha de boot.
- Corrigido em `0.2.2`: permissão do menu agora é `sftp-manager:view`; teste mantém a composição com módulo sem `__file__`. Wheel `47flare_sftp_manager-0.2.2-py3-none-any.whl`, SHA-256 `57a136d82ce5857d22a4d99b5182679bdbe07e9abb8c0c29de0ad5ea4c121345`, instalada offline na venv; hash conferido no CT. Restart aplicado, serviço ativo e UI confirmou Current/Desired/Applied Active.
- A rota `/sftp-manager/` confirma que o blueprint montou, mas devolve `integration_not_configured`: o formulário Plugin Settings está pré-preenchido para o único adapter demo6, ainda sem submissão. Nenhum host/path/port é introduzido pelo browser.
- Settings em espera: `dev_demo6_enabled=true`, conta DEV sintética `acc_7258c0d64b0f4b2a8350322daff484cf` e fingerprint pinado. A submissão habilita ao Superadmin operações remotas no demo6 e exige confirmação no momento da ação pelo controlo interativo.
- As falhas identificadas eram validação/integração SDK da composição (não CSRF, autorização ou persistência). O pedido inicial foi persistido corretamente. Ainda não foi criado acesso nem enviado ficheiro para o site; faltam os settings, criação no Dashboard, operações SFTP, isolamento prático e teste real de revogação.

## Testes

- `tests.test_sftp_linux_agent` + `tests.test_sftp_manager`: 45/45 passaram localmente com Python 3.12.14 e Flask de `devdata/testdeps`, incluindo regressão para o loader verificado sem `__file__`.
- Wheel DEV 0.2.2 SHA-256: `57a136d82ce5857d22a4d99b5182679bdbe07e9abb8c0c29de0ad5ea4c121345`.
- Validações reais nos CTs: Plugin Manager enable persistido, composição aplicada depois de corrigir pacote, Core ativo, agent/sshd ativos, política efetiva, listener/host-key handshake e rejeição de password-only OpenSSH.
- O harness OpenSSH real está em `tests/linux_integration/test_sftp_demo6_real.py`; upload/download/edição/eliminar, shell/password/forward reais, isolamento por SFTP, modos de ficheiro e revogação não foram executados ainda.

## Servers Manager e dependências

Contrato consultado: Core API 1.1.0, Plugin Contract 1.0 e Resource Registry v1, commit `b4f8953859c07d23e61e5b9ad8b62e03b478a03`. O Plugin Manager tem o plugin ativo. O settings adapter DEV é temporário e restrito ao demo6.

O contrato público disponível não fornece um resolver operacional alojamento→servidor→endpoint SFTP e referência administrativa segura. A integração normal precisa de resolver/composition root host-owned que consuma recursos autorizados, verifique relação e scopes, estado ativo, endpoint/porta, fingerprint pinado, capabilities e referência opaca reconhecida no agente. O adapter temporário cobre só demo6 até esse contrato estar disponível.

## Backups e rollback

- CT47001: `/root/sftp-manager-demo6-backup` (0700) contém cópias da wheel/configs/units anteriores e backups dos ficheiros originais preservados.
- CT47000: `/root/sftp-manager-core-backup-20261113` (0700) contém cópias consistentes das SQLite, `plugins.json` anterior, chave de config e wheel. Não restaurar DBs sobre novas escritas sem reconciliação.
- Rollback detalhado: [sftp-demo6-dev-runbook.md](sftp-demo6-dev-runbook.md). Desativar pelo Plugin Manager, revogar todos os acessos antes da paragem normal, parar só units demo6 e nunca restaurar SQLite antiga sobre escritas mais recentes.

Não foi feito push nem merge.
