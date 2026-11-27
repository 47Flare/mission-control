# MC-SERVERS-SFTP-02 — binding autorizado de alojamento para agente SFTP

**Versão candidata:** Servers Manager 1.5.4. **Contratos:** Plugin Contract v1.0, Core API 1.1.0, Resource Registry v1. **Branch de trabalho:** `feature/servers-manager`.

## Fonte operacional observada no CT 47001

Foi feita apenas leitura através do procedimento SSH estrito existente. A configuração real do agente é `/etc/47flare-sftp-manager-demo6/agent.json`; a configuração do listener de cliente é `/etc/ssh/sshd_config_sftp_demo6`. O agente tem `server_id=sharedhost-demo6-dev`; o perfil existente chama-se `demo6-dev` e declara `hosting_id=demo6` e jail `/srv/47flare-sftp-demo6`.

O `agent.json` declara um listener de controlo TLS em `10.50.0.101:9443`. Este é o endpoint administrativo agente↔Atlas, **não** o destino do cliente SFTP. O listener OpenSSH separado declara `ListenAddress 192.168.1.101`, `Port 2222`, `internal-sftp`, `PasswordAuthentication no`, `AllowTcpForwarding no` e `PermitTunnel no`. A host key Ed25519 configurada nesse listener foi verificada por `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key_sftp_demo6.pub`: `SHA256:r2WGXM8s9aneHp24tj5RRBYxZ+p2jOvWcdHMX6/QMV4`.

Nenhum ficheiro foi alterado no CT. Os caminhos de certificados/chaves privadas existem no ficheiro do agente, mas não foram lidos nem copiados para este plugin ou documentação.

## Resolução implementada

`servers_manager.sftp_binding.RegistryValidatedSftpTargetResolver` implementa o DTO esperado pelo target resolver do SFTP Manager. É stateless em relação ao armazenamento de inventário: não cria tabela, cache persistente ou endpoint paralelo. O composition root confiável fornece, por callback/valores atuais, uma projeção estrita do perfil do agente (`server_id`, `hostings` e apenas `hosting_id` por perfil) e a configuração do listener SFTP dedicado. O resolver não aceita a configuração TLS completa nem campos de caminhos/segredos. Valida em cada chamada a identidade autenticada e o contexto da conta; obtém `hosting` e `server` por `resources.get()`; verifica estados/conta; e exige que `resources.related(server_id, relation)` contenha exatamente o alojamento ativo selecionado.

Apenas depois destas verificações procura a tripla exata `(account_id, hosting_id, server_resource_id)` na projeção host-owned. Exige estado ativo, `agent_id` igual ao `server_id` configurado no agente, `administrative_ref` existente em `agent_config.hostings`, igualdade exata do `agent_hosting_id` com o perfil e endpoint, porta, fingerprint e capacidades válidos. Dados inválidos, alvo ausente, perfil retirado, relação revogada, conta divergente, erro/ausência de scope ou configuração inconsistente devolvem `None` (não pronto). Fontes callback são consultadas a cada pedido para a revogação não ficar presa a snapshot de arranque.

O resultado contém só IDs do Registry (`account_id`, `hosting_id`, `server_resource_id`), identidade de agente (`agent_id`/`server_id`), endpoint/porta de cliente, fingerprint, capacidades e referência administrativa opaca. Não inclui caminho de jail, certificados, chaves privadas, tokens nem credenciais. O DTO não oferece shell, comandos ou operação de ficheiros.

## Registo host-owned ainda necessário

O Plugin Contract não dá a um plugin método para registar capacidades/ports noutro plugin durante `register`; `PluginSource.port_keys` é allowlist do composition root e `CoreServices.plugin_ports` é snapshot imutável. Assim, o Core não foi alterado. A integração operacional requer que a composição host-owned injete uma instância do resolver em `plugin_ports["sftp-manager"]["hosting_target_resolver"]`, com:

- uma vista `context.resources` autorizada para `hosting`, `server`, `virtual_machine`, `container` e relações `servers-manager.*.hosts_hosting` (contexto de conta Superadmin quando aplicável);
- `CoreServices.identity`, `client_context` e a porta aprovada `core.account_context`;
- uma projeção read-only da configuração real do agente (`server_id`, `hostings`), sem `tls.private_key`, CA, certificados ou estado SQLite;
- os bindings explícitos por IDs do Registry, perfil do agente e configuração OpenSSH dedicada.

Esta projeção é o binding administrativo mínimo, não um inventário de alojamentos/servidores alternativo. Os IDs do Registry e a relação ativa continuam a vir do Resource Registry. O `agent_hosting_id` é confrontado com o `hosting_id` do perfil efetivo do agente. Endpoint e pin devem vir exclusivamente da configuração administrativa do listener SFTP, nunca de `hostname`, `ip_address`, `management_port`, `management_protocol` ou `ssh_fingerprint` genéricos do Servers Manager. O serviço SFTP Manager continua responsável por revalidar o entitlement `sftp-manager.access` antes do efeito remoto.

Antes de instalar, o host também precisa aprovar a porta `hosting_target_resolver` e os scopes de leitura acima para SFTP Manager. Essa allowlist é privada ao host; não deve ser simulada por alteração no manifesto do plugin. O contrato existente no SDK basta para a porta consumidora, mas o registo e a origem de configuração são uma mudança de composição host-owned pendente.

## Testes

`tests/test_servers_manager_sftp_binding.py` valida resolução via relação Registry, dois tenants, contexto Superadmin emitido pelo Core, binding ausente/revogado, relação removida/inativa, servidor/agente divergente, perfil inexistente, endpoint malformado, porta booleana, fingerprint inválida, capacidades insuficientes e ausência de segredos/caminhos no DTO. Estes testes usam Registry e configuração sintéticos; não equivalem a instalação da porta no Core nem a ligação SFTP real.

Executado: `.venv\Scripts\python.exe -m unittest tests.test_servers_manager_sftp_binding -v` — 9 aprovados. A suite `tests.test_servers_manager` não carregou nesta worktree: a revisão atual de `tests/test_servers_manager.py` importa `core.account_context`, módulo que não existe no checkout Core desta branch. Essa alteração paralela foi preservada. A wheel `47flare_servers_manager_plugin-1.5.4-py3-none-any.whl` foi construída offline a partir da árvore commitada com setuptools 84.2.1/wheel 0.48.0 e `SOURCE_DATE_EPOCH=1704067200`; `plugin-dev.ps1 verify` confirmou SHA-256 `2ba0973689a83d94ac6b89c09dcaf70966856b18b70112dfe158ba63738d5126`. O artefacto contém `servers_manager/sftp_binding.py`. Não houve escrita, reinício ou alteração de configuração no CT 47001.

## Pendências

- O CT 47001 tem um perfil de agente para `demo6`; não foi encontrada nesse ficheiro uma associação entre esse identificador e IDs do Resource Registry para conta/servidor. O composition root tem de fornecer a tripla explícita, confirmada pelas relações ativas, em vez de inferir o servidor/conta.
- Não existe a porta ativa na composição host-owned atual; portanto o resolver não está ainda injetado nem a integração operacional concluída.
- É necessária validação pelo SFTP Manager após a injeção: criação e revogação de uma chave sintética, endpoint/pin exibidos, operação recusada depois da revogação e isolamento de conta. Não se alteraram alojamentos reais nesta missão.
