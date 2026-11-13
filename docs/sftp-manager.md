# SFTP Manager

Plugin Atlas para administrar acessos SFTP autenticados exclusivamente por chaves Ed25519. O Dashboard recebe apenas a chave pública; a chave privada permanece no dispositivo do cliente. Gerar um par com `ssh-keygen -t ed25519 -a 64 -f 47flare-sftp` e importar só o ficheiro `.pub`.

## Estado

A branch implementa UI PT/EN, contrato SDK/Core API 1.1.0, permissões verificadas no handler, SQLite própria e idempotente, auditoria Core e publicação/atualização/invalidação de referências `sftp_access` através de `context.resources`. Inclui agente Linux enumerado, HTTPS mTLS, helper OpenSSH e adapter DEV fixo demo6 desligado por omissão.

A distribuição `0.2.0` está instalada offline no Core DEV CT47000 e aparece no Plugin Manager como **Installed / Disabled**. A composição funciona. A ativação e os settings do adapter DEV ainda não foram aplicados pelo Dashboard.

No CT47001, o agente e o OpenSSH dedicado estão ativos. O SFTP é `192.168.1.101:2222` com host key Ed25519 pinada. A API mTLS de gestão é privada em `10.50.0.101:9443`. O SSH administrativo `*:22` não foi alterado. O webroot entra no chroot por bind mount único, sem mudar owner, mode ou ACL originais.

O adapter DEV só deixa Superadmin aceder ao demo6 e não cria grants a clientes. O ID da conta DEV de teste é metadado host-owned. A integração normal com Servers Manager ainda depende de resolver autorizado para conta, alojamento, servidor, endpoint, porta, host key e `administrative_ref`. Não são consultadas bases privadas do Servers Manager ou Core.

O fluxo real de ficheiros só pode ser declarado concluído depois da ativação/configuração no Dashboard, criação de uma chave, testes OpenSSH e revogação. Ver [runbook demo6 DEV](sftp-demo6-dev-runbook.md), [contrato de integração](../SFTP_MANAGER_INTEGRATION_CONTRACT.md) e [relatório](sftp-agent-linux-report.md).

## Testes automatizados locais

Em 2026-11-13 passaram 44 testes locais: 32 do SFTP Manager e 12 do agente Linux, incluindo snapshot de política ligado ao hash da configuração, mTLS nas fixtures, recuperação, concorrência e isolamento lógico. O harness OpenSSH real no demo6 é opt-in e não usa adapters simulados; precisa de uma chave criada no Atlas.

Wheel DEV `0.2.0`, SHA-256: `2d2c4ac7bdddc1260509bbf97060d9fac27c17801534353a837da07eb747e548`.
