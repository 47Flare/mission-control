# SFTP Manager — contrato de integração v1

Compatibilidade declarada: Plugin Contract v1.0, Core API 1.1.0 e Resource Registry v1 (referência publicada `feature/atlas-resource-registry`, código `798cde5ac570fa18068ac8e3c062d76d79a4c7ad`; diretriz atual consultada em `b4f8953`). O plugin não altera o Core nem o Domainer. A ausência de adapters deixa o plugin indisponível e não deve impedir a composição de outros plugins/Core.

## Fronteiras

- **Core** é a autoridade de identidade, conta ativa, contexto de alojamento, permissões, sessão, CSRF e auditoria.
- **Domainer** mantém o inventário e deve resolver a relação entre conta, alojamento, domínio e servidor através de uma interface pública host-owned.
- **SFTP Manager** conserva metadados de credenciais e pede operações enumeradas ao agente; não armazena ficheiros nem chaves privadas.
- **Resource Registry** indexa referências partilháveis de acessos SFTP fornecidos por este plugin; não é inventário operacional de hosting nem substitui o resolver.
- **Agente** resolve o identificador administrativo do alojamento no inventário local confiável. Recebe identificadores e uma chave pública, nunca caminhos nem comandos.

## SDK e carregamento

Plugin SDK/Core API `1.1.0`. Distribuição `47flare-sftp-manager`, entry point `47flare.core.plugins:sftp-manager`, factory `sftp_manager:create_plugin`, manifesto em `sftp_manager/manifest.json`. O composition root confiável deve aprovar explicitamente a distribuição, declarar `PluginSource.port_keys=("sftp-manager",)` e ativar `sftp-manager`. Instalar uma wheel não aprova nem ativa o plugin.

O plugin regista um blueprint por `PluginContext`, políticas por endpoint e permissões `sftp-manager:view`, `sftp-manager:create`, `sftp-manager:replace-key`, `sftp-manager:revoke`, `sftp-manager:admin` e `sftp-manager:agents`. O Core aplica CSRF nos métodos mutáveis e autorização em cada rota. As operações de escrita revalidam a autorização Core e a delegação imediatamente antes de contactar o agente. Os handlers validam novamente a relação entre o registo, o cliente e o `hosting_id` resolvido no servidor.

O plugin pede ao host apenas o bundle `CoreServices.plugin_ports["sftp-manager"]`. Sem bundle, resolver ou repositório, as operações falham de forma fechada e o lifecycle continua sem efeitos externos. Se o repositório existir mas o agente faltar, continua a ser possível consultar o estado já registado; criar/revogar/substituir fica indisponível. Isto preserva a independência de Core e plugins quando uma integração está ausente.

O manifesto declara o Resource Registry v1 e o recurso fornecido `sftp_access`. Quando o host fornece `context.resources`, o plugin regista a referência após criar o acesso, atualiza metadata após substituir a chave e invalida a referência após revogação. Só publica `label`, `username`, fingerprint pública, estado e ID do alojamento; não publica endpoint, chave pública completa, path ou `administrative_ref`. O serviço `sftp-manager` tem de estar associado e ativo na conta segundo o catálogo host-owned. A política host-owned deve aprovar explicitamente a fonte e configurar o scope de leitura para consumidores; o provider precisa também de leitura `sftp_access` com a permissão `sftp-manager:view` para confirmar uma invalidação já aplicada quando uma operação remota é repetida. A declaração no manifesto não concede acesso. Sem `context.resources`, o plugin mantém compatibilidade com composições anteriores e continua a depender do resolver/repositório/agente.

O ID e a revisão do recurso partilhado ficam na base de dados própria do plugin. `initialize_schema()` migra explicitamente schema v1 para v2, acrescentando estes campos. Não se consulta a store do Registry diretamente nem bases de dados de outros plugins. O host deve preparar a associação de serviço antes de ativar a publicação.

## Bundle host-owned `sftp-manager` v1

O bundle é construído no composition root e só contém capacidades aprovadas para este plugin. A implementação `SftpHTTPSAgent` pode ser configurada com endpoints e certificados cliente aprovados pelo host:

```python
{
  "hosting_resolver": HostingResolver,
  "repository": AccessRepository,
  "agent": SftpAgent,
  "clock": Clock,  # opcional; UTC do sistema se ausente
}
```

### `HostingResolver`

- `list_authorized(identity, client_id, permission) -> Sequence[SftpHosting]`: lista apenas alojamentos dentro do âmbito efetivo do principal/delegação e da permissão Core indicada. A implementação é host-owned; não confia em IDs enviados pelo browser.
- `list_for_admin() -> Sequence[SftpHosting]`: só chamado por handler cuja identidade é Superadmin e cuja rota tem `sftp-manager:view`.
- `resolve(client_id, hosting_id) -> SftpHosting | None`: pesquisa exata e não ambígua, sem enumerar tabelas privadas do Domainer.

`SftpHosting` tem `hosting_id`, `client_id`, nome/domínio, `server_id`, nome do servidor, endpoint SFTP estável, porta, fingerprint SSH host key pinado (`SHA256:`), estado, estado de gestão, capacidades e `administrative_ref`. Este último é um identificador opaco e validado (não um path). O resolver só declara `management_state="ready"` quando o alojamento e servidor estão ativos, existe agente autorizado, endpoint e host key fingerprint foram configurados por canal administrativo confiável e o servidor garante autenticação por chave pública e conta restrita. O plugin recusa operações sem fingerprint válido e mostra-o para comparação no cliente SFTP. Servidores externos sem agente retornam estado não configurado/indisponível.

O Core `hosting_context(hosting_id)` tem de devolver o proprietário do mesmo alojamento. O plugin usa `ClientContext.owner_account_id` para procurar inventário; o Core avalia separadamente `access_account_id` e delegações. O plugin rejeita discrepância entre `HostingContext.owner_account_id` e `SftpHosting.client_id`. O domínio principal e endpoint são dados explícitos do inventário; não derivar endpoint do registo A do domínio.

### `AccessRepository`

Implementação persistente, plugin-owned e transacional, injetada pelo host. `sftp_manager/repository.py:SQLiteAccessRepository` implementa a interface em ficheiro separado; o host deve pré-criar diretório dedicado com permissões `0700`, passar caminho absoluto e chamar explicitamente `initialize_schema()` numa fase de instalação/migração aprovada. O lifecycle plugin não cria DB/schema. Métodos estão tipados em `sftp_manager/contracts.py`; listagens estão limitadas a 100 registos por resposta. A store impõe idempotência de operação, `BEGIN IMMEDIATE` e uma operação remota pendente por alojamento, suportando `pending → active`, `active → revoking → revoked` e `active → replacing → active`. Resultado remoto desconhecido fica pendente para reconciliação; não se repete com outro ID automaticamente. Nunca persiste chave privada, password ou segredo do agente. O Resource Registry é apenas o índice partilhado de referências; não substitui esta store do plugin.

### `SftpAgent`

- `capabilities(server_id) -> Mapping`; mutating calls fail closed unless the agent confirms public-key-only auth, restricted SFTP, internal-sftp, chroot, ForceCommand, no shell/password/forwarding and the requested operation.
- `create_access(server_id, administrative_ref, access_id, operation_id, public_key) -> AgentResult`
- `revoke_access(server_id, access_id, operation_id) -> AgentResult`
- `replace_key(server_id, access_id, operation_id, public_key) -> AgentResult`
- `list_accesses(server_id, administrative_ref) -> Sequence[Mapping]`
- `status(server_id) -> Mapping`

`AgentResult` só confirma sucesso quando `status="applied"` e repete exatamente `operation_id`; `username` é obrigatório na criação. Timeout/resultado ambíguo deixa a operação pendente e é exposto sem detalhes internos. O agente deve autenticar/cifrar a ligação, autorizar o servidor chamador, rejeitar replay/ID reutilizado com payload diferente, persistir idempotência e não expor endpoint de shell/comando. O agente resolve `administrative_ref` no inventário local e deriva o diretório; qualquer path vindo do plugin/cliente é proibido.

## Chaves, isolamento e credenciais

Aceitar apenas linha OpenSSH `ssh-ed25519` cujo blob SSH codifique algoritmo e 32 bytes. O plugin calcula fingerprint SHA256 e guarda a chave pública somente no adapter. Chaves privadas nunca atravessam o browser para o backend. A UI orienta `ssh-keygen -t ed25519 -a 64`; importa-se apenas `.pub`. O SDK/Core não oferece uma implementação auditada para gerar e exportar OpenSSH Ed25519 no browser, portanto não é apresentada geração no Dashboard.

O agente instala apenas chaves públicas. O username e diretório são determinados por inventário confiável. O servidor tem de usar uma identidade Unix restrita, chroot/internal-sftp, `ForceCommand internal-sftp`, sem shell, forwarding, tunneling ou password. O diretório chroot tem de ter owner/permissões OpenSSH corretos; o conteúdo gravável deve ser subdiretório dedicado. Não alterar ownership/permissões dos sites existentes sem ensaio isolado. O processo PHP/Nginx precisa de compatibilidade de escrita explicitamente validada.

### Agente Linux nesta branch

`sftp_manager.agent` implementa o executor `SftpLinuxAgent`, HTTP HTTPS com mTLS (`SftpAgentHTTPServer`), probe read-only de `sshd -T` e gravação atómica de authorized keys; `SftpHTTPSAgent` implementa o adapter do lado do host. O processo corre como utilizador de serviço sem root. Slots Unix `sftp_*`, grupo leitor das chaves, chroot e política SSH são pré-provisionados. O agente não cria utilizadores, não modifica `sshd_config`, não altera permissões/ownership dos sites e não aceita caminhos nem comandos nos pedidos. O helper `47flare-sftp-authorized-keys` emite apenas uma chave Ed25519 com `restrict`.

O CLI tem ações `init` e `serve`; `init` cria somente a store SQLite dedicada, por chamada explícita. `serve` liga-se a um endereço concreto e porta não privilegiada. TLS requer CA cliente e allowlist de fingerprints SHA-256, além de validação normal do certificado/hostname no cliente. Não há instalador que configure contas Unix, OpenSSH ou firewall; deployment exige provisionamento e revisão operacional autorizados.

## Auditoria e operações

O `AuditSink` do Core recebe eventos com client/hosting/server/access IDs, fingerprint, operação e resultado. Nunca recebe chave pública inteira, privada, token, cookie, credencial administrativa ou resposta de erro não sanitizada. O SDK atual permite emissão, não consulta histórica de eventos; a vista Superadmin de auditoria aguarda contrato Core de leitura.

Antes de qualquer agente real: adapter durável, contrato Domainer adotado, implementação e revisão do agente, autenticação mútua, pinning/validação de identidade, proteção de replay, host keys SSH, política de revogação, quotas e runbook de reconciliação têm de ser aprovados no ambiente de laboratório. O plugin atual não abre portas, altera sshd, instala users nem contacta servidor real por omissão.

## Domainer: lacuna observada

Na worktree `feature/domain-watcher` consultada nesta missão, os tipos públicos em desenvolvimento incluem `Domain`, `HostingServer`, `HostingAssignment` e `HostingServerView`; existem relações de domínio/conta para servidor. A branch estava dirty com alterações ainda não commitadas. O metadata publicado para `domain-watcher.hosting` é de catálogo (`name`, `hosting_type`, `managed_by`); `domain-watcher.domain.hosted_on` relaciona domínio com alojamento. As referências externas do Registry são opacas e não seguem nos DTOs dos consumidores. Não existe relação pública alojamento→servidor, endpoint SFTP ou referência administrativa.

SFTP Manager não infere endpoint nem servidor apenas por `context.resources` e não consulta store do Domainer. O host deve aprovar scopes de leitura para os tipos/relações necessários e fornecer um resolver host-owned (como `hosting_resolver` acima) que descubra recursos autorizados via `context.resources` e devolva DTO seguro com `server_id`, endpoint/porta, host key pinada, capacidades e `administrative_ref` opaca, validada e reconhecida pelo agente. Só deve devolver endpoint quando o serviço estiver ativo e autorizado para SFTP. Hoje não há contrato/capacidade confirmada que construa essa associação; não modificar Domainer ou Core nesta missão.

## Fases e estado real

Implementado nesta branch: package do plugin, manifesto Resource Registry v1, UI PT/EN, autorização Core, validação Ed25519 e fingerprint de host key, repositório próprio, idempotência, auditoria sanitizada, publicação de `sftp_access` via `context.resources` e agente Linux mTLS com inventário local, operações enumeradas, journal e recuperação. Os testes unitários locais cobrem helper, isolamento lógico, concorrência, recuperação e mTLS. O harness OpenSSH real é opt-in e loopback-only em `tests/linux_integration/test_sftp_agent_real.py`.

Simulado em testes: Core ports, inventário, armazenamento e agente. Não é integração real nem prova de instalação/funcionamento em Linux.

Pendente: configuração/homologação SQLite pelo host, resolver Domainer/Registry→alojamento/servidor/endpoint, deployment/revisão operacional do agente, execução do harness em Linux real, hardening sshd/chroot, testes FileZilla/WinSCP, leitura de auditoria Superadmin e ativação pela composição host. O CT100 foi consultado em leitura no node1 e a configuração `nodes/node1/lxc/100.conf` não existe. Não foi iniciado nem alterado qualquer servidor.

Risco de conteúdo: SFTP permite ao cliente substituir ficheiros do próprio site. Se PHP ou tarefas agendadas os executarem, uploads podem executar código com os privilégios do alojamento. Isolamento de CPU, memória e processos não é garantido pelo chroot/SFTP; deve ser comprovado por servidor. O plugin não altera controlos globais de hosting.
