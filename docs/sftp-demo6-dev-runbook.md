# Runbook — SFTP Manager no demo6 DEV

Atualizado: 2026-11-14. Âmbito: Atlas DEV CT47000 e alojamento demo6 no CT47001, autorizado para testes destrutivos. Sem outros alojamentos, SSH administrativo, DNS público, firewall ou Core.

## Contratos e instalação

Foi usado o Plugin Manager e os contratos oficiais do SDK/Core API 1.1.0 e Resource Registry v1. A wheel `47flare-sftp-manager 0.2.5` foi instalada offline no ambiente do Core DEV e a unit `47flare-core-standalone.service` reiniciada; o Core ficou ativo. A navegação e operações foram verificadas na sessão Superadmin. A wheel tem SHA-256 `90aa815de3d98207ba744058a1dd60289a992e231892212a42ca055b9b39a615`.

O adapter DEV está ligado apenas ao demo6 e à conta sintética já configurada. Nenhuma integração consulta SQLite ou stores privadas de outros plugins. As referências de acesso usam `context.resources`.

## Destino e endpoint

- CT47001 `sharedhost`; webroot confirmado: `/var/www/demo6`, owner `demo_demo6` UID 984, grupo `www-data` GID 33, modo `2750`.
- Jail: `/srv/47flare-sftp-demo6`, `root:root` modo `755`, com bind mount apenas do webroot em `/site`.
- Endpoint SFTP real: `192.168.1.101:2222`; host key Ed25519 `SHA256:r2WGXM8s9aneHp24tj5RRBYxZ+p2jOvWcdHMX6/QMV4`.
- API de gestão mTLS privada: `10.50.0.101:9443`.
- O serviço administrativo global `ssh.service` continua ativo em `*:22`; não foi editado, parado ou reiniciado.

## Conta e política OpenSSH

O slot real é `sftp_demo6e2e`, UID 984/GID 983 (os mesmos do dono original do site), diretório home `/nonexistent`, shell `/usr/sbin/nologin`. A conta de site `demo_demo6` não foi desbloqueada nem alterada. A password authentication está desligada na configuração SFTP dedicada; nenhum segredo de password foi emitido ou guardado para utilizadores. A identidade técnica possui apenas um hash aleatório não conhecido, necessário para o OpenSSH não rejeitar uma conta marcada como locked antes da verificação da chave. A autenticação global por password também permanece desligada.

`/etc/ssh/sshd_config_sftp_demo6` usa `AllowUsers sftp_demo6e2e`, `AuthenticationMethods publickey`, Ed25519, `ForceCommand internal-sftp`, `ChrootDirectory /srv/47flare-sftp-demo6`, `PermitTTY no` e forwarding desativado. O serviço dedicado valida `sshd -t` e o snapshot root-owned `/run/sshd/47flare-sftp-demo6-policy.txt` antes de iniciar.

Diretórios do agente:

- Estado privado: `/var/lib/47flare-sftp-manager-demo6`, `sftpagent:sftpagent`, modo `0700`; SQLite modo `0600`.
- Chaves autorizadas: `/var/lib/47flare-sftp-manager-demo6-authorized_keys`, `sftpagent:sftpkeys`, modo `2750`; ficheiros de chave modo `0640`. Está separado da pasta privada do SQLite, permitindo ao helper limitado `sftpkeys` ler apenas as chaves autorizadas.
- Configuração do agente: `/etc/47flare-sftp-manager-demo6/agent.json`, `root:sftpagent`, modo `0640`.
- Configuração OpenSSH dedicada: `/etc/ssh/sshd_config_sftp_demo6`, `root:sftpagent`, modo `0640`; a alteração de leitura de grupo não afeta o `sshd_config` global.

As units `47flare-sftp-demo6-sshd.service` e `47flare-sftp-demo6-agent.service` estão ativas. O agente é `sftpagent`, sem root/capabilities e com `NoNewPrivileges=yes`. O CT não suporta namespaces de mount systemd; não foram adicionadas diretivas incompatíveis. Configuração dedicada em `devdata/agent-demo6.json`, `devdata/47flare-sftp-demo6-sshd.service`, `devdata/47flare-sftp-demo6-agent.service` e `devdata/47flare-sftp-demo6-policy-marker.py`.

## Demonstração real concluída

1. Ativação/configuração no Dashboard Superadmin e visualização de demo6 como disponível.
2. Criação do acesso SFTP com chave Ed25519; o Dashboard indicou o utilizador `sftp_demo6e2e` e fingerprint da chave.
3. Cliente OpenSSH/SFTP real autenticou-se em `192.168.1.101:2222` com host key pinada.
4. Upload, download, edição por substituição e eliminação concluídos em ficheiros de teste com prefixo `sftp-demo6-e2e-`.
5. Listagem/leitura de `/site` funcionou; `/var/www/demo5`, `/etc/passwd` e traversal para fora do chroot foram recusados.
6. Password-only, shell remoto e TCP forwarding foram recusados.
7. `stat` Linux confirmou o ficheiro de teste como `demo_demo6:www-data`, modo `660`. O webroot continuou `demo_demo6:www-data`, modo `2750`.
8. Revogação feita no Dashboard; o admin mostrou `revoked`, o ficheiro da chave foi removido e uma nova ligação OpenSSH com a mesma chave foi recusada.

Resultado dos testes: 48 testes locais do plugin/agente passaram. No ensaio real, 2 cenários passaram com a chave ativa (manipulação/isolamento e restrições); o cenário de revogação foi executado depois da revogação e também passou. Não foram usados adapters simulados para declarar estes resultados.

## Diagnóstico corrigido durante a ativação

- O primeiro arranque após a troca de slot falhou porque o snapshot de política ainda exigia o nome antigo `demo_demo6`. O runtime foi corrigido para o slot fixo `sftp_demo6e2e`.
- O agente falhou fechado ao comparar o digest da configuração, porque `sftpagent` não conseguia ler a configuração root-only. A leitura foi concedida apenas ao grupo técnico.
- A primeira autenticação falhou porque `sftpkeys` não podia atravessar o diretório privado do SQLite. O desenho final separa a pasta das chaves e mantém o estado `0700`/SQLite `0600`.
- O primeiro parser do teste não reconhecia `*` na saída `sftp ls -l` do cliente Windows. A saída Linux `stat` foi verificada diretamente e o parser foi tornado compatível com essa apresentação.
- Nenhuma alteração foi feita ao Core para contornar autenticação, CSRF, permissões ou composição.

## Backups e rollback

Backups protegidos (modo `0700`):

- CT47001: `/root/sftp-manager-demo6-backup-20261114` — configuração do agente/OpenSSH, policy marker, package anterior, base de estado e wheels. Inclui cópias pré-alteração. Não restaurar um SQLite antigo por cima de operações posteriores.
- CT47000: `/root/sftp-manager-core-backup-20261114` — cópias consistentes das bases e estado de plugins, configurações e wheels. Só referência de recuperação; não repor estado anterior sem reconciliar escritas posteriores.

Para fechar o endpoint SFTP de teste, sem tocar no SSH administrativo:

```sh
systemctl stop 47flare-sftp-demo6-agent.service
systemctl stop 47flare-sftp-demo6-sshd.service
```

Rollback normal: revogar todos os acessos no Dashboard, desativar o plugin pelo Plugin Manager, reiniciar apenas `47flare-core-standalone.service` se a composição o exigir, e parar/desativar apenas as duas units demo6. Preservar a base do agente e as chaves revogadas até terminar a reconciliação. Repor configurações a partir das cópias pré-alteração apenas após revisão dos ficheiros exatos. Não alterar `/etc/ssh/sshd_config`, chaves administrativas, firewall, DNS, Nginx, PHP-FPM, vhosts nem outros alojamentos.

## Dependência pendente do Servers Manager

O contrato atual não fornece uma resolução operacional autorizada de alojamento → conta → servidor → endpoint SFTP, porta, host-key fingerprint e referência administrativa opaca. O adapter DEV temporário é fixo ao demo6 e Superadmin. A integração permanente requer DTO/resolver host-owned usando recursos/contratos autorizados, com relações, estado, scopes e endpoint validados. Não ler bases privadas de plugins.
