# Relatório — SFTP Manager / agente Linux

Data: 2026-11-13  
Branch: `feature/sftp-manager`  
Base de contratos: Atlas Resource Registry v1, commit `b4f8953859c07d23e61e5b9ad8b62e03b478a03`  
Estado: implementação local; sem commit novo nesta continuação.

## Trabalho preservado e alterações

Os commits da branch foram preservados: `be66fb9`, `12836be`, `3e5fac9`, `993839b`, `741832e`. Esta alteração adiciona agente Linux, cliente HTTPS mTLS, CLI `47flare-sftp-agent`, helper OpenSSH `47flare-sftp-authorized-keys`, testes unitários/harness OpenSSH e atualização dos contratos/documentação.

O agente opera como utilizador de serviço sem root, com inventário local de referências opacas e slots Unix pré-criados. Não cria contas de sistema, não altera `sshd_config`, DNS ou firewall, não muda permissões/ownership dos sites e não aceita paths ou comandos de rede. O probe `sshd -T` falha fechado se a configuração não confirma Ed25519, autenticação por chave pública, SFTP interno, chroot, `ForceCommand`, ausência de password/shell/TTY/forwarding. As authorized keys são instaladas/removidas atomicamente. Um journal SQLite mantém idempotência e recuperação; transporte HTTPS exige TLS 1.2+, CA cliente e fingerprint permitido.

`create_access` recebeu `access_id` estável na chamada ao agente para recuperar operações após falha entre a gravação de chave e a conclusão no journal.

## Testes

Executado com Python 3.12.14 e dependências da venv Atlas:

- `tests.test_sftp_linux_agent`: 8/8 passaram, incluindo mTLS autorizado/negado, operações limitadas, idempotência, recuperação, concorrência e separação lógica por alojamento em fixtures.
- `tests.test_sftp_manager`: 32/32 passaram.
- `tests.test_core_plugins` e `tests.test_core_contract_example`: 23/23 passaram contra Atlas `feature/atlas-resource-registry` em `b4f8953`.
- Total: 63/63, executados com wheel recém-construída e instalada numa pasta isolada.
- SHA-256 wheel: `a713f9b0af04f153e854f23126e09e5c054862148ce0fc7cbed718608754cce5`.

O harness `tests/linux_integration/test_sftp_agent_real.py` foi adicionado para laboratório Linux descartável e loopback, com `server_id`/referências `lab-*`, host key pinada e certificado mTLS. Cobre Ed25519, SFTP put/get/edição/remoção, isolamento cross-host, password/shell, port forwarding, revogação, criação concorrente e snapshot opcional UID/GID/modo de ficheiro preexistente. Requer `SFTP_AGENT_E2E_ENABLE=1`.

## Laboratório Linux e segurança

A consulta read-only `pct status 100` no node1 devolveu `Configuration file 'nodes/node1/lxc/100.conf' does not exist`. CT100 não está disponível; não foi iniciado, criado ou alterado. WSL/Docker também não fornecem runtime Linux neste posto. O agente não foi exercitado em Linux real, portanto requisitos de OpenSSH, chroot, isolamento do kernel, compatibilidade de permissões PHP-FPM/Nginx ou comportamento SFTP permanecem sem validação empírica. É necessário um operador restaurar/preparar CT descartável e indicar endpoint loopback/janela do ensaio.

Nenhum servidor, alojamento, SSH administrativo, DNS ou firewall foi alterado. Não foi testado FileZilla/WinSCP.

## Resource Registry e Domainer

Contrato consultado: Plugin Contract 1.0, Core API 1.1.0 e Resource Registry v1. `context.resources` é in-process e o acesso de consumidores depende de grants aprovados pelo host. SFTP Manager publica `sftp_access` por `context.resources`; o Registry não substitui a store própria do plugin nem concede grants automaticamente.

Na worktree Domain Watcher, com alterações paralelas ainda não commitadas, metadata de alojamento observado é de catálogo e a relação publicada liga domínio a alojamento. External refs do Registry são opacas e não aparecem no DTO de consumidor. Falta associação pública alojamento→servidor e endpoint SFTP seguro. O composition root precisa aprovar scopes/grants e fornecer um `hosting_resolver` host-owned que use `context.resources` autorizado e devolva servidor, endpoint/porta, host key pinada, capacidades e `administrative_ref` opaca validada. O agente resolve essa referência no inventário local. Não foram consultadas bases privadas nem alterados Core/Domainer.

## Documentação

Atualizados `SFTP_MANAGER_INTEGRATION_CONTRACT.md`, `docs/sftp-manager.md` e este relatório. O procedimento de configuração/deployment OpenSSH ainda exige revisão operacional antes de instalação.
