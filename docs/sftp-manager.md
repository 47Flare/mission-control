# SFTP Manager

Plugin Atlas para administrar acessos SFTP autenticados exclusivamente por chaves Ed25519. O Dashboard recebe apenas a chave pública; a chave privada permanece no dispositivo do cliente. Gerar um par com `ssh-keygen -t ed25519 -a 64 -f 47flare-sftp` e importar só o ficheiro `.pub`.

## Estado

A branch implementa UI PT/EN, contrato SDK/Core API 1.1.0, permissões verificadas no handler, SQLite própria e idempotente, auditoria Core e publicação/atualização/invalidação de referências `sftp_access` através de `context.resources`. Inclui agente Linux enumerado, HTTPS mTLS, helper OpenSSH e adapter DEV fixo demo6 desligado por omissão.

A distribuição `0.2.2` está instalada offline e ativa no Core DEV CT47000. Corrige duas incompatibilidades do SDK Atlas corrente: `Blueprint.root_path` vem de `__spec__.origin` no loader verificado e a permissão do item de menu coincide com o manifesto (`sftp-manager:view`). A rota está montada; o adapter demo6 continua desligado até as settings aprovadas serem guardadas.

No CT47001, o agente e o OpenSSH dedicado estão ativos. O SFTP é `192.168.1.101:2222` com host key Ed25519 pinada. A API mTLS de gestão é privada em `10.50.0.101:9443`. O SSH administrativo `*:22` não foi alterado. O webroot entra no chroot por bind mount único, sem mudar owner, mode ou ACL originais.

O adapter DEV só deixa Superadmin aceder ao demo6 e não cria grants a clientes. O ID da conta DEV de teste é metadado host-owned. A integração normal com Servers Manager ainda depende de resolver autorizado para conta, alojamento, servidor, endpoint, porta, host key e `administrative_ref`. Não são consultadas bases privadas do Servers Manager ou Core.

O fluxo real de ficheiros só pode ser declarado concluído depois da ativação/configuração no Dashboard, criação de uma chave, testes OpenSSH e revogação. Ver [runbook demo6 DEV](sftp-demo6-dev-runbook.md), [contrato de integração](../SFTP_MANAGER_INTEGRATION_CONTRACT.md) e [relatório](sftp-agent-linux-report.md).

## Testes automatizados locais

Em 2026-11-13 passaram 44 testes locais: 32 do SFTP Manager e 12 do agente Linux, incluindo snapshot de política ligado ao hash da configuração, mTLS nas fixtures, recuperação, concorrência e isolamento lógico. O harness OpenSSH real no demo6 é opt-in e não usa adapters simulados; precisa de uma chave criada no Atlas.

Wheel DEV `0.2.2`, SHA-256: `57a136d82ce5857d22a4d99b5182679bdbe07e9abb8c0c29de0ad5ea4c121345`.
