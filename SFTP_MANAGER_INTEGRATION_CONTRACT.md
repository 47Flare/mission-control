# SFTP Manager — contrato de integração v1

Compatibilidade declarada: Plugin Contract v1.0, Core API 1.1.0 e Resource Registry v1; diretriz oficial consultada na branch `feature/atlas-resource-registry`, commit `b4f8953859c07d23e61e5b9ad8b62e03b478a03`. O plugin não altera o Core nem o Domainer. A ausência de adapters deixa o plugin indisponível e não deve impedir a composição de outros plugins/Core.

## Fronteiras

- **Core** é a autoridade de identidade, conta ativa, contexto de alojamento, permissões, sessão, CSRF e auditoria.
- **Domainer** mantém o inventário e deve resolver a relação entre conta, alojamento, domínio e servidor através de uma interface pública host-owned.
- **SFTP Manager** conserva metadados de credenciais e pede operações enumeradas ao agente; não armazena ficheiros nem chaves privadas.
- **Resource Registry** indexa referências partilháveis de acessos SFTP fornecidos por este plugin; não é inventário operacional de hosting nem substitui o resolver.
- **Agente** resolve o identificador administrativo do alojamento no inventário local confiável. Recebe identificadores e uma chave pública, nunca caminhos nem comandos.

## Adapter DEV temporário: demo6

`sftp_manager.dev_demo6` está desligado por omissão e só aceita valores namespaced do Superadmin. O destino fica fixo no código: conta Core configurada, alojamento `demo6`, servidor `sharedhost-demo6-dev`, referência `demo6-dev`, endpoint `192.168.1.101:2222` e API mTLS `https://10.50.0.101:9443`. Não recebe do browser hostname, porta, path, comando, utilizador Unix ou referência administrativa.

O Core continua a validar sessão, CSRF e `core:authenticated`; o plugin revalida as permissões `sftp-manager:*`, conta e alojamento em composições com `HostingContext`. O adapter só permite Superadmin e o único alojamento demo6. Não altera o Core nem concede autorização a clientes. A integração normal continua dependente de o host fornecer resolver e scopes aprovados.

O adapter usa a SQLite própria do SFTP Manager em `/var/lib/47flare-sftp-manager-demo6/` e certificados mTLS privados em `/etc/47flare/sftp-manager-demo6/`. A chave privada cliente é exclusiva de `flarecore`, modo `0600`. Na fase DEV o ID de conta é uma configuração host-owned fixa para a conta de teste; o adapter não expõe alojamentos a clientes nem concede grants e só permite operações a Superadmin. A associação normal do serviço `sftp-manager` às contas elegíveis continua pendente. O plugin regista referências apenas por `context.resources` e não consulta SQLite do Core nem de outros plugins.

O agente CT47001 reutiliza o utilizador `demo_demo6`, sem alterar password, shell, home, UID/GID, ownership, modos ou ACL do webroot. Um jail root-owned expõe somente um bind mount de `/var/www/demo6`. A porta SFTP 2222 tem daemon e host key próprios; o SSH administrativo continua inalterado na porta 22. O agente corre como `sftpagent` sem capacidades e com `NoNewPrivileges`; a unit separada de sshd valida `sshd -T` na inicialização e publica em `/run/sshd` um snapshot root-owned ligado ao hash da configuração. O agente recusa o snapshot se a configuração divergir. Esta verificação evita depender de namespaces de montagem ou sudo, indisponíveis neste LXC. `internal-sftp` usa `umask 0007` e bloqueia alterações de atributos, symlinks e hard links.

## SDK e carregamento

Plugin SDK/Core API `1.1.0`. Distribuição `47flare-sftp-manager`, entry point `47flare.core.plugins:sftp-manager`, factory `sftp_manager:create_plugin`, manifesto em `sftp_manager/manifest.json`. O composition root confiável deve aprovar explicitamente a distribuição, declarar `PluginSource.port_keys=("sftp-manager",)` e ativar `sftp-manager`. Instalar uma wheel não aprova nem ativa o plugin.

O plugin regista um blueprint por `PluginContext`, usa `core:authenticated` como política Core em cada endpoint e declara permissões de negócio `sftp-manager:view`, `sftp-manager:create`, `sftp-manager:replace-key`, `sftp-manager:revoke`, `sftp-manager:admin` e `sftp-manager:agents`. Os handlers revalidam explicitamente a permission Core e o âmbito do alojamento; os efeitos de escrita voltam a autorizar imediatamente antes de contactar o agente. O Core aplica CSRF nos métodos mutáveis. Este arranjo também funciona no standalone DEV, cujo provider de autorização local só aceita `core:authenticated` para Superadmin. No adapter demo6 a verificação adicional é Superadmin-only e fixa ao demo6.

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

O agente instala apenas chaves públicas. O username e diretório são determinados por inventário confiável. O servidor usa uma identidade Unix restrita, chroot/internal-sftp, `ForceCommand internal-sftp`, sem shell, forwarding, tunneling ou password. No demo6 o chroot contém apenas o bind mount do site; uploads herdam UID `demo_demo6` e GID `www-data`, sem alterar as permissões existentes. A policy `umask 0007` está validada por `sshd -T`; os modos criados no filesystem e compatibilidade funcional PHP-FPM/Nginx ainda aguardam o teste real de upload.

### Agente Linux nesta branch

`sftp_manager.agent` implementa o executor `SftpLinuxAgent`, HTTP HTTPS com mTLS (`SftpAgentHTTPServer`), probe read-only de `sshd -T` e gravação atómica de authorized keys; `SftpHTTPSAgent` implementa o adapter do lado do host. O processo corre como utilizador de serviço sem root. Slots Unix `sftp_*`, grupo leitor das chaves, chroot e política SSH são pré-provisionados. O agente não cria utilizadores, não modifica `sshd_config`, não altera permissões/ownership dos sites e não aceita caminhos nem comandos nos pedidos. O helper `47flare-sftp-authorized-keys` emite apenas uma chave Ed25519 com `restrict`.

O CLI tem ações `init` e `serve`; `init` cria somente a store SQLite dedicada, por chamada explícita. `serve` liga-se a um endereço concreto e porta não privilegiada. TLS requer CA cliente e allowlist de fingerprints SHA-256, além de validação normal do certificado/hostname no cliente. Não há instalador que configure contas Unix, OpenSSH ou firewall; deployment exige provisionamento e revisão operacional autorizados.

### Deployment DEV do demo6

No CT47001, o perfil exclusivo `demo6-dev` reutiliza o utilizador já existente `demo_demo6`, com slot único, jail `/srv/47flare-sftp-demo6` e bind mount só de `/var/www/demo6`. O agente `sftpagent` escuta mTLS em `10.50.0.101:9443`; sshd isolado escuta `192.168.1.101:2222` com host key Ed25519 dedicada e fingerprint pinada. `ssh.service`/porta 22 continuam inalterados. As units não alteram config SSH global ou permissões do site.

Este LXC não permite os namespaces de mount que systemd precisaria para `ProtectSystem`/`ReadWritePaths`; as diretivas foram retiradas apenas das duas units novas. O agente tem `NoNewPrivileges=yes`, capabilities vazias e nenhum sudo. Antes do sshd arrancar, helper root-owned verifica a política efetiva `sshd -T` e grava snapshot root-owned em `/run/sshd`, com digest do config; o agente valida digest/owner antes das operações. O estado real atualmente validado inclui API mTLS autorizada/negada, capabilities OpenSSH, listener e fingerprint obtida por `ssh-keyscan`. Operações SFTP e revogação ainda requerem chave criada no Dashboard.

## Auditoria e operações

O `AuditSink` do Core recebe eventos com client/hosting/server/access IDs, fingerprint, operação e resultado. Nunca recebe chave pública inteira, privada, token, cookie, credencial administrativa ou resposta de erro não sanitizada. O SDK atual permite emissão, não consulta histórica de eventos; a vista Superadmin de auditoria aguarda contrato Core de leitura.

Antes de integrar alojamentos para clientes, o host precisa do resolver/association do Servers Manager, scopes aprovados, política de quotas, observabilidade e revisão/rollback do rollout. A exceção Superadmin-only demo6 está instalada no CT DEV e o agente real responde por mTLS; ainda não há chave de acesso criada pelo Dashboard nem prova de operações de ficheiros SFTP nesta execução. O harness do demo6 é distinto dos testes unitários simulados.

## Domainer: lacuna observada

Na worktree `feature/domain-watcher` consultada nesta missão, os tipos públicos em desenvolvimento incluem `Domain`, `HostingServer`, `HostingAssignment` e `HostingServerView`; existem relações de domínio/conta para servidor. A branch estava dirty com alterações ainda não commitadas. O metadata publicado para `domain-watcher.hosting` é de catálogo (`name`, `hosting_type`, `managed_by`); `domain-watcher.domain.hosted_on` relaciona domínio com alojamento. As referências externas do Registry são opacas e não seguem nos DTOs dos consumidores. Não existe relação pública alojamento→servidor, endpoint SFTP ou referência administrativa.

SFTP Manager não infere endpoint nem servidor apenas por `context.resources` e não consulta store do Domainer. O host deve aprovar scopes de leitura para os tipos/relações necessários e fornecer um resolver host-owned (como `hosting_resolver` acima) que descubra recursos autorizados via `context.resources` e devolva DTO seguro com `server_id`, endpoint/porta, host key pinada, capacidades e `administrative_ref` opaca, validada e reconhecida pelo agente. Só deve devolver endpoint quando o serviço estiver ativo e autorizado para SFTP. Hoje não há contrato/capacidade confirmada que construa essa associação; não modificar Domainer ou Core nesta missão.

## Fases e estado real

Implementado nesta branch: package do plugin, manifesto Resource Registry v1, UI PT/EN, autorização Core, validação Ed25519 e fingerprint de host key, repositório próprio, idempotência, auditoria sanitizada, publicação de `sftp_access` via `context.resources` e agente Linux mTLS com inventário local, operações enumeradas, journal e recuperação. Em DEV, a wheel foi instalada e validada no Atlas; o Plugin Manager apresenta o plugin instalado e desativado. O agente/sshd isolado demo6 estão ativos no CT47001. Testes unitários locais cobrem helper, isolamento lógico, concorrência, recuperação, snapshot e mTLS. O harness OpenSSH real dedicado é `tests/linux_integration/test_sftp_demo6_real.py`.

Simulado em testes: Core ports, inventário, armazenamento e agente. Não é integração real nem prova de instalação/funcionamento em Linux.

Pendente: ativar/configurar o plugin no Dashboard, criar chave Ed25519 pelo SFTP Manager, executar upload/download/edição/remoção, testar acesso fora do chroot, password/shell/forwarding, compatibilidade de modos PHP-FPM/Nginx e revogação efetiva. O resolver permanente alojamento→servidor/endpoint também depende de contrato operacional do Servers Manager. Não se alterou SSH administrativo nem qualquer outro site.

Risco de conteúdo: SFTP permite ao cliente substituir ficheiros do próprio site. Se PHP ou tarefas agendadas os executarem, uploads podem executar código com os privilégios do alojamento. Isolamento de CPU, memória e processos não é garantido pelo chroot/SFTP; deve ser comprovado por servidor. O plugin não altera controlos globais de hosting.
