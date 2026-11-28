# MC-SFTP-CREATE-503-01 — Diagnóstico do 503 de criação

## Estado inicial

Em 2026-11-28, a rota do SFTP Manager devolveu o erro genérico `sftp_manager_unavailable` (503). Os serviços `47flare-sftp-synthetic-a-agent` e `47flare-sftp-synthetic-a-sshd` estavam ativos no CT 47001. A consulta limitada ao journal do agente entre 02:15 e 02:30 UTC não encontrou entradas. O handler do plugin convertia exceções inesperadas em 503 sem as registar; os logs existentes não identificavam a etapa.

O estado observado do Core DEV após esse pedido foi a release `atlas-mc-logs-01-e5a2697`, Core e worker ativos, health 200, SFTP Manager 0.3.0 aplicado. A instabilidade transitória vista numa listagem de serviços foi seguida por arranque dos dois serviços às 02:30:14 UTC; não foi encontrada uma entrada de erro do Core associada ao pedido nesse intervalo. Esta observação, por si só, não prova que o reinício causou o 503.

## Instrumentação 0.3.1

Foi acrescentado diagnóstico limitado ao fluxo de criação. O log inclui somente uma etiqueta de etapa, o nome da classe de exceção e um código estável validado/allowlist. Não inclui mensagem livre da exceção, chave pública, chave privada, IDs de conta/alojamento/acesso, operação, nem conteúdo do pedido.

Etapas registadas: revalidação de autorização, leitura de entitlement, pré-validação do agente, associação de serviço, validação de entrada, reserva/completação no repositório, auditoria, chamada/resposta do agente e publicação no Resource Registry. Erros esperados de validação não são registados como falhas inesperadas.

Esta versão serve para identificar a causa do pedido real; não declara o E2E concluído nem substitui a correção da causa quando comprovada.

## Validação local

- `tests/test_sftp_manager.py`: 48 aprovados.
- `tests/test_sftp_linux_agent.py`: 13 aprovados, 1 ignorado por exigir Linux real.
- `tests/test_plugin_distributions.py`: 21 aprovados.
- `git diff --check`: aprovado.

## Operação real

Em 2026-11-28 às 02:44:33 UTC, depois de instalar a 0.3.1, foi feito o único novo pedido de criação autorizado no Dashboard. O Core registou apenas:

```text
sftp_create_failed stage=repository_reserve error_type=OperationalError error_code=none
sftp_create_failed stage=manager_create error_type=OperationalError error_code=none
```

A autorização, revalidação, entitlement, resolução do alojamento e pré-validação do agente passaram: o código só chega à reserva SQLite depois dessas etapas. A pré-validação consulta as capacidades do agente. A exceção na reserva ocorre antes de `agent.create_access()`, portanto a chave pública não foi enviada para instalação. O journal do agente não emitiu entradas no intervalo.

### Causa comprovada

A reserva usa `SQLiteAccessRepository.begin_create()`. A versão instalada espera o schema 3 e insere `principal_id` em `sftp_accesses`. Uma consulta SQLite estritamente read-only ao schema do próprio SFTP Manager mostrou `sftp_schema.version=2`; a tabela não tem `principal_id` nem `registry_relation_id`. Assim, a inserção da reserva falha antes de qualquer pedido ao agente. Esta conclusão resulta da instrução SQL e dos nomes/versão do schema; a mensagem SQLite livre não foi registada.

O Core compõe o port SFTP a partir de `demo_module.build_demo6_bundle(...)`; esse adapter fixa o repositório em `/var/lib/47flare-sftp-manager-demo6/access.sqlite3`. Portanto o binding sintético A está a usar o banco de metadados do adapter demo6. A pasta e o ficheiro estão em modos `0700`/`0600`, propriedade `flarecore`, e o filesystem está montado `rw`; não há evidência para atribuir o erro a permissões ou mount read-only.

Não executei `initialize_schema()` nesse banco. Embora seja a migração oficial aditiva para v3, mudaria o schema da base associada a `demo6-dev`, contra a instrução de preservar esse perfil. O contrato host-owned atual também não oferece caminho de repositório por binding. Para prosseguir sem tocar em demo6, falta o Core disponibilizar um armazenamento SFTP isolado para o perfil sintético A (por exemplo, `core.plugin_storage` aprovado ou um caminho dedicado host-owned por binding) e provisioná-lo com schema 3. Não alterei Core nem outros plugins.

O 503 ocorreu antes da reserva concluir; a tabela não recebeu um acesso e o agente não recebeu a chave pública de criação. A chave privada de teste foi removida localmente. Não houve ligação OpenSSH, transferência, isolamento ou revogação, pois não existiu credencial emitida.

## Estado de entrega

- SFTP Manager 0.3.1 ativo/aplicado no Atlas DEV; health 200. Hash da wheel: `cf6ac7c55baa5e847321903851d9db81296d45474cb5bd0a440848e696dbce84`.
- Backup e rollback do executor: `/opt/47flare-core-standalone/backups/plugin-sftp-manager-20261128T024234Z` e `venv-previous` correspondente.
- Agente sintético A no CT 47001 permaneceu ativo; não houve chamada de criação. `demo6-dev`, perfis, alojamentos comerciais e permissões SQL não foram alterados.
- O bloqueio remanescente é exclusivamente armazenamento host-owned por perfil, com schema v3. Após essa capacidade, a validação SFTP real ainda precisa de uma criação pelo Dashboard e das transferências/revogação.

## Reavaliação após atlas-sftp-storage-01-c0d8f73

Em 2026-11-28, a instrução `codex-ct exec 47000 -- ...` funcionou através do wrapper autorizado; não foi usado `pct exec`. A release ativa lida no CT era `atlas-mc-logs-02-a4c7ea7`. O endpoint de estado do Plugin Manager reportou SFTP Manager 0.3.1 como `desired=true` e `applied=true` (prefixo de composição `bf21d161082e`). Não foram repetidas migrações, alterações de permissões ou configuração de perfis.

### Central Logs e gateway

A página autenticada `https://mc.47flare.com/dashboard/admin/logs-audit?from=2026-11-27&to=2026-11-28&plugin=sftp-manager...` foi recarregada e devolveu `HTTP ERROR 502`. O separador de detalhe/criação SFTP para o alojamento Registry sintético A também devolveu HTTP 502 pelo browser. O defeito é reproduzível nesta data. Como o acesso disponível só permite executar comandos dentro do CT 47000 e não alcança o proxy/Caddy do CT 47001, não atribuo a origem do 502 ao Core, proxy ou rede sem evidência. O pedido de diagnóstico ao Atlas deve incluir ambos os caminhos, hora UTC da reprodução e o estado do serviço web, sem pedir alteração de políticas.

### Estado do worker

O serviço `47flare-bo-auth.service` estava ativo no CT 47000. O `47flare-core-plugin-worker.service` falhou repetidamente ao construir a aplicação, com exceção sanitizada `core.plugin_operation_lock.PluginOperationBusy: plugin_operation_busy` na aquisição de `PluginOperationLock` durante `create_standalone_app`. Houve arranques breves entre as tentativas; não foi executado restart manual nem alterado o Core. Isto é uma falha host-owned no worker/composição e pode ser relevante para tarefas do plugin, mas os logs consultados não ligam esse erro a um pedido atual de criação SFTP.

### Limite de correlação e E2E

O separador SFTP existente mostrava a resposta genérica de indisponibilidade de um pedido anterior, mas ao recarregar/navegar o gateway passou a devolver 502. Não foi submetido um novo formulário, portanto não há nova linha `sftp_create_failed` que permita distinguir autorização, binding, reserva, chamada do agente ou instalação da chave após o armazenamento v3. Não se repetiu uma operação potencialmente criadora sem poder observar a resposta nem reconciliar o resultado. Nenhuma chamada nova ao agente foi demonstrada; nenhum acesso SFTP, chave ou transferência real foi criado nesta reavaliação. Não alterar o estado anterior de demo6, synthetic-a, contas comerciais ou permissões.

Conclusão: ainda não existe defeito SFTP Manager comprovado nesta ocorrência e não foi produzida nova wheel. Para retomar o E2E é necessário o Atlas corrigir/diagnosticar os HTTP 502 no gateway e resolver a colisão/ocupação do `PluginOperationLock` do worker; depois deve ser submetida uma única criação pelo fluxo oficial e correlacionada pelos diagnósticos sanitizados já implementados.

## MC-SFTP-E2E-07 — diagnóstico e correção 0.3.2

Com o Core recuperado, o formulário oficial voltou a responder. A primeira submissão desta sessão recebeu HTTP 400 `invalid_request`. A observação posterior do detalhe revelou que a submissão tinha criado um registo `pending`; por isso, a hipótese anterior de `operation_id` vazio e de ausência de registo estava errada. A página agora fornece um UUID gerado pelo servidor como valor inicial, mas isso não explica a falha anterior.

A inspeção do contrato publicado MC-LOGS-02 (`PLUGIN_AUDIT_LOG_CONTRACT_V1`) identificou ainda incompatibilidade no sink de auditoria SFTP: o plugin enviava IDs brutos, fingerprint e ID da operação como campos livres, enquanto o Core só aceita `category`, `result`, `severity`, `reason_code` e `metadata` allowlisted. Após a reserva, isso podia falhar no evento `create_requested` e transformar a operação numa indisponibilidade. A versão 0.3.2 passa a emitir códigos de evento estáveis, resultado/categoria/gravidade permitidos e metadata limitada a tipo, hash de recurso, operação, serviço e estado. Não emite IDs, fingerprint, chave ou token idempotente. Falhas de criação enviam também um evento técnico best-effort `create_failed`, com fase allowlisted e HTTP 503, sem texto ou classe da exceção, conteúdo ou dados da chave.


## MC-SFTP-E2E-07 — reconciliação segura 0.3.3

O formulário atual mostra a linha `MC-SFTP-E2E-07 synthetic A` como `pending`, com o fingerprint da chave pública de teste. A pesquisa no Central Logs, filtrada para SFTP Manager, conta A e fluxo técnico em 2026-11-28, não devolveu eventos. O serviço `47flare-sftp-synthetic-a-agent.service` e o listener sintético estavam ativos. O registo pendente confirma que a reserva precedeu a falha. No código 0.3.2, a emissão de auditoria acontece imediatamente após a reserva e antes de `agent.create_access`; a versão anterior passava campos livres com IDs, fingerprint e operation ID, incompatíveis com o contrato allowlisted MC-LOGS-02. Assim, a falha ocorreu no envio da auditoria antes da chamada ao agente. O Core não deixou texto de exceção/correlação consultável para esse pedido, pelo que a classe/mensagem concreta não é recuperável. A correção da incompatibilidade do sink está em 0.3.2; o estado `pending` agora precisa de retoma com o mesmo operation ID original.

A 0.3.3 acrescenta uma procura estrita pelo mesmo cliente, alojamento, principal, descrição e chave pública, limitada a registos `pending`. Quando há correspondência única, o plugin reutiliza o access ID e o operation ID originais e deixa o agente aplicar a sua deduplicação idempotente. Não é criado um segundo acesso nem consumido outro slot. Se houver mais do que uma correspondência, o processo falha fechado; chaves, descrição, alojamento ou proprietário diferentes não recuperam a operação pendente. Os testes abrangem o reenvio após falha no sink, o repositório SQLite real, os limites de quota e a recusa de identidades/conteúdos diferentes.

Testes locais em 2026-11-28: `tests.test_sftp_manager` e `tests.test_plugin_distributions` — 73 aprovados; `git diff --check` aprovado. A 0.3.3 foi instalada pelo executor oficial, mas a retoma real revelou uma incompatibilidade com a interface do repositório host-owned; por isso a transferência OpenSSH ainda não foi iniciada.

## MC-SFTP-E2E-07 — compatibilidade do repositório host-owned 0.3.4

Após instalação da 0.3.3, a mesma submissão do formulário devolveu 503. O Central Logs registou `sftp-manager.create_failed`, correlation ID `3ed8016afb924f5ca8b49c704a14d42d`, fase `pending_recovery_lookup`, código HTTP 503. A pesquisa operacional de somente leitura no CT 47000, limitada à janela `04:42:55–04:43:10 UTC`, encontrou `error_type=AttributeError` na fase `pending_recovery_lookup` (seguido pelo wrapper da fase `manager_create`). Isto confirma a incompatibilidade: a implementação 0.3.3 chamou `find_pending_create`, método não disponibilizado pelo port de repositório host-owned; esse port oferece `list_accesses`, `begin_create` e os restantes métodos do contrato existente. A falha ocorreu antes da chamada ao agente.

A 0.3.4 usa a otimização `find_pending_create` quando existir e, caso contrário, descobre o mesmo registo através de `list_accesses` limitado a cliente, alojamento, principal, descrição e chave pública. A correspondência tem de ser única e estar `pending`; os outros dados não são consultados e nenhum acesso novo é criado durante a reconciliação. Não requer alteração do Core, de perfil ou do schema. O novo teste cobre precisamente o port host-owned sem a extensão otimizada.

A instalação 0.3.3 foi feita pelo executor oficial; o primeiro comando tentou uma cópia de `plugin-dev.ps1` com hash do executor desatualizado e foi recusado antes de transferir ou parar serviços. Repetido pelo MC-DEVOPS-01 alinhado com o SHA-256 host-owned `4fd44e2c76aedf7e15989a07b4fd054676ec29c6787d4951ced2ceda7fef49dc`, o deploy instalou a 0.3.3 com backup `/opt/47flare-core-standalone/backups/plugin-sftp-manager-20261128T044226Z`; Core e worker mantiveram health 200. A composição após instalação confirmou SFTP Manager `0.3.3` como Desired/Applied. O ensaio atual deixou um só acesso pendente no alojamento sintético A; a chave não chegou ao agente nesta tentativa. Demo6, alojamentos comerciais e permissões ficaram intactos.

## MC-SFTP-E2E-07 — motivo do bloqueio de política 0.3.5

Após a correção do port de repositório, o retry chegou ao agente mas o Core recusou-o no preflight. O evento MC-LOGS-02 às `04:47:27 UTC` indicou `agent_preflight`; o journal Core mostrou `SftpHostingUnavailable`. Leituras administrativas confirmaram que o `server_id` do binding (`sharedhost-sftp-synthetic-a`) coincide com o `server_id` do perfil no CT 47001 e a rota reportou o agente alcançável, versão 1.0.0. A consulta do `sshd -T` dedicado para o utilizador sintético mostrou autenticação pública, `internal-sftp`, chroot no jail A, `nologin`, password/forwarding bloqueados e parâmetros do helper de chaves esperados. Uma avaliação local read-only de `agent_runtime._build(...).capabilities(...)`, como `sftpagent_syntheta`, confirmou todas as capacidades e `create_access` como prontos.

Para correlacionar o valor visto pelo Core sem expor dados do host, 0.3.5 acrescenta ao log técnico um `reason_code` fixo e separado para política/capacidades/operação e expõe no endpoint administrativo existente apenas o booleano `security_policy_ready` já fornecido pelo agente. O endpoint não devolve configuração ou chaves. A 0.3.5 também corrige a resposta JSON quando a validação do alojamento devolve `SftpHostingUnavailable`, evitando erro interno 500. O código não altera políticas nem configuração de servidor. Testes dirigidos para esta instrumentação e resposta estão incluídos nesta versão.

## MC-SFTP-E2E-07 — falha na finalização host-owned

Às `05:00:14 UTC`, a única submissão de criação autorizada nesta execução chegou ao agente SFTP e falhou ao finalizar o registo no repositório. A Central de Logs mostrou `sftp-manager.access_create_requested` (`pending`) e `sftp-manager.create_failed`, correlação `28e4be01c4c84f00bdf80d1f5d0b7c5f`, etapa `repository_complete`, HTTP 503. O journal do Core confirmou `error_type=AttributeError` nessa etapa; não foi encontrada mensagem de exceção mais específica nos logs operacionais autorizados. A etapa ocorre depois de `agent.create_access()` devolver resultado aplicado e utilizador, pelo que esta chamada confirma que a chave foi aceite/aplicada pelo agente. O journal do serviço do agente não continha entradas nesse intervalo.

### Causa comprovada e estado de segurança

O serviço do SFTP Manager chama `repository.finish_create(access_id, result)` depois da resposta aplicada do agente. A leitura do `current` no CT 47000 identificou a release ativa `atlas-core-stability-02-7646408`. No ficheiro dessa release, `app/core/sftp_manager_host.py`, o router host-owned de perfis implementa `begin_create` e `get_access`, mas o seu allowlist `_ACCESS_ID_METHODS` só despacha `begin_revoke`, `finish_revoke`, `begin_replace`, `finish_replace` e operações de referência Registry. `finish_create` está ausente. O router rejeita métodos fora desse conjunto com `AttributeError`; portanto a incompatibilidade é no port host-owned do Core, não no fluxo do agente nem nos entitlements.

O painel confirma a credencial como `pending`. A vista administrativa só apresenta o botão “Revogar” para estado `active`, e o repositório também só permite iniciar revogação a partir de `active`. Por isso não é possível reconciliar ou revogar esta credencial pelo fluxo oficial atual enquanto a finalização continuar bloqueada. Não repeti a criação, não tentei acesso SFTP, não manipulei o repositório/Core diretamente e não fiz chamadas fora do contrato. A chave privada de teste permanece local em `devdata` para a retoma controlada; não está incluída no Git. O agente pode ainda aceitar essa chave, pelo que o acesso deve ser tratado como potencialmente ativo até à revogação.

### Alteração mínima host-owned necessária

O Core deve acrescentar `finish_create` ao allowlist `_ACCESS_ID_METHODS` do `_ProfileRepositoryRouter`, despachando-a pelo `access_id` apenas quando exatamente um repositório associado reconhecer o registo, tal como os restantes métodos do port. O teste host-owned deve cobrir a finalização do registo pendente no repositório do perfil correto, a recusa de IDs ambíguos/ausentes e a preservação do isolamento entre `synthetic-a` e `demo6-dev`. Depois de publicar essa alteração, a retoma deve reutilizar a mesma criação pendente e chave/operação idempotentes, confirmar o estado `active`, executar as operações OpenSSH previstas e revogar pela interface oficial. Não é necessária nova wheel do SFTP Manager para esta incompatibilidade.

Não foram realizados upload, listagem, download, teste de isolamento por sessão SFTP ou revogação. A versão SFTP Manager continua em `0.3.5` (wheel SHA-256 `5d4a600011e4fc72d4839a6d3bd3c8a60c5c9457961b2d70f22f2ac848df2a06`, commit `e15e8579f37acb671a8bdb5cd2126360f7dddb57`). `demo6-dev`/2222, o perfil sintético A/2223, alojamentos comerciais e permissões SQL não foram modificados nesta investigação.

## MC-SFTP-E2E-09 — confirmação da chave e reconciliação bloqueada

Em 2026-11-28, a leitura autorizada do `current` no CT 47000 identificou a release ativa `atlas-mc-ux-customer-04-74f1d96-r2`. O ficheiro ativo `app/core/sftp_manager_host.py` continua sem `finish_create` no allowlist `_ACCESS_ID_METHODS`, pelo que a correção Core anunciada ainda não está ativa no DEV.

No CT 47001, através de `codex-ct`, confirmei o serviço `47flare-sftp-synthetic-a-agent.service` ativo e a existência do ficheiro de chave do utilizador sintético. `ssh-keygen -lf` devolveu o fingerprint Ed25519 `SHA256:7XfZhtH01QlMeNamXKXBBx+9F+D6ISMtrU7ocqEHQ1s`, igual ao que a linha `MC-SFTP-E2E-07 synthetic A` apresenta no Dashboard. O conteúdo da chave não foi lido nem registado. Isto comprova que a chave está instalada no helper autorizado do OpenSSH, embora ainda não tenha sido validada uma sessão SFTP autenticada.

A vista oficial continua a mostrar a única operação com esse label/fingerprint como `pending`, sem ação de revogação. A consulta da Central de Logs MC-LOGS-02 por correlação `28e4be01c4c84f00bdf80d1f5d0b7c5f` devolve exatamente dois eventos do plugin: `sftp-manager.access_create_requested` (`pending`) e `sftp-manager.create_failed` (`failed`, etapa `repository_complete`, HTTP 503). Os detalhes são sanitizados: ator com hash, operação, hash/tipo do recurso, serviço, estado e código HTTP; não contêm chave, credenciais ou IDs brutos. Assim, o contrato de auditoria do plugin está operacional para este percurso.

Não tentei criar outra chave, autenticar, transferir ficheiros ou chamar diretamente o agente. O port oficial não consegue atualmente promover o registo pendente a `active`; o fluxo de revogação também rejeita estados que não sejam `active`, e o painel não apresenta a ação para o registo pendente. A preparação de revogação é manter a mesma operação/chave e aguardar o Core publicar `finish_create`; depois, repetir exatamente a submissão idempotente no Dashboard, confirmar `active` e revogar imediatamente pelo botão oficial antes dos testes de ficheiros. Sem essa operação host-owned, não há caminho permitido para completar a reconciliação ou assegurar que a chave deixou de funcionar. Não foram feitas alterações ao plugin, agente, perfis ou recursos; `demo6-dev` e os alojamentos comerciais permanecem intactos.

## MC-SFTP-E2E-FINAL — autenticação recusada pelo estado da conta Linux

Em 2026-11-28, após o Core indicar que a operação anterior estava reconciliada e revogada, confirmei que o ficheiro autorizado da chave antiga já não existia no perfil `synthetic-a`. Uma tentativa OpenSSH independente com a respetiva credencial terminou em `Permission denied (publickey)` (255). A conta Linux, contudo, está marcada `L` (`passwd -S`) e o journal do listener regista `User sftp_syntha0001 not allowed because account is locked`; assim, a recusa da chave antiga não demonstra isoladamente que o sshd tenha chegado a avaliar a chave.

Com autorização recebida imediatamente antes da submissão, criei uma única credencial de substituição pelo formulário oficial para a conta/alojamento sintético A. O Dashboard confirmou `active`, o utilizador `sftp_syntha0001`, o endpoint `192.168.1.101:2223` e o fingerprint da chave Ed25519 correspondente à chave privada local. O fingerprint da host key obtido por `ssh-keyscan` coincidiu com o valor do Dashboard (`SHA256:PLD1J0fQn3pipmDCFMjFMprF8jtH9shaKXAYYSyfk9I`). Não foi copiada nem registada qualquer chave privada.

A sessão OpenSSH/SFTP foi recusada antes de abrir um canal (`Permission denied (publickey)`, saída 255). A correlação pelo `codex-ct` confirmou que o ficheiro autorizado estava instalado, os serviços do agente e listener estavam ativos, e o journal registou novamente a conta como bloqueada. A inspeção efetiva (`sshd -T`) confirma para a porta 2223 `AuthenticationMethods publickey`, `PasswordAuthentication no`, `KbdInteractiveAuthentication no`, `AllowTcpForwarding no`, `AllowAgentForwarding no`, `ForceCommand internal-sftp` e `ChrootDirectory /srv/47flare-sftp-synthetic-a`.

Como não houve sessão, não foram feitos upload, listagem, download, verificação de integridade nem teste de navegação/jail ou autenticação cruzada na porta 2222. Revoguei a credencial recém-criada pelo botão oficial; o Dashboard passou a mostrar `revoked`, o ficheiro autorizado deixou de existir no CT 47001 e uma nova tentativa OpenSSH independente foi recusada com saída 255. A recusa posterior e a remoção do ficheiro confirmam que a chave revogada não está disponível ao helper do listener. Não alterei `/etc/passwd`/shadow, a configuração OpenSSH, os listeners, o agente, `demo6-dev`/2222 ou recursos comerciais. Os ficheiros temporários locais de transferência não foram enviados a lado nenhum e não há credencial ativa deixada por este ensaio.

**Bloqueio concreto para concluir o E2E:** o perfil sintético cria utilizadores com conta Linux bloqueada, mas o listener OpenSSH rejeita essa conta antes da autenticação por chave. É necessária uma decisão/configuração host-owned para permitir a autenticação por chave a este tipo de conta sem habilitar password, shell ou forwarding. Não apliquei uma alteração à conta ou ao OpenSSH durante esta validação. Até essa correção, a criação/revogação pelo Dashboard funciona, mas o caminho de ficheiros e o isolamento por sessão permanecem por validar.

## MC-SFTP-SSH-AUTH-01 — autenticação por chave e E2E concluídos

Em 2026-11-28, a inspeção por `codex-ct` confirmou que o provisionamento deixou `sftp_syntha0001` bloqueado (`passwd -S` = `L`). O listener SFTP dedicado usa `UsePAM no`; o bloqueio era feito pelo próprio sshd ao validar a conta, antes da consulta da chave. A configuração efetiva da porta 2223 já restringia o método a `publickey`, tinha `PasswordAuthentication no`, `KbdInteractiveAuthentication no`, `PermitTTY no`, `DisableForwarding yes`, `ForceCommand internal-sftp` e chroot em `/srv/47flare-sftp-synthetic-a`. O sshd administrativo na porta 22 também anuncia password e teclado interativo desativados. A conta tem shell `/usr/sbin/nologin` e não tinha `~/.ssh/authorized_keys` convencional.

Antes de alterar a conta, `/usr/sbin/sshd -t -f /etc/ssh/sshd_config_sftp_synthetic_a` passou. Foi preservada apenas a linha shadow anterior da conta sintética, em backup root:root, diretório `0700`, ficheiro `0600`: `/var/backups/47flare-sftp-synthetic-a-auth/sftp_syntha0001.shadow-before-20261128T070935Z`. Para a desbloquear sem password conhecida, o host atribuiu um hash SHA-512 de uma cadeia aleatória de 256 bits gerada em memória e descartada imediatamente. Não foi definida nem retida password em texto claro. A opção de password/keyboard-interactive permaneceu desativada nos dois sshd efetivos. Após a alteração, `sshd -t` passou novamente e a conta passou a `P`; a configuração efetiva e os serviços foram revalidados sem restart. A representação correta neste OpenSSH é uma conta não marcada pelo sentinel de bloqueio, com um hash impossível de conhecer, combinada com métodos de password desativados no daemon. O agente continua sem gerir a criação de contas Unix; esta correção aplicou-se ao único slot sintético A pré-provisionado.

### E2E OpenSSH observado

Com aprovação específica para esta credencial, o Dashboard criou o acesso `MC-SFTP-SSH-AUTH-01 synthetic A`, fingerprint Ed25519 `SHA256:q0stj5+w4+NVuSzmW/4UKRVDEF3C5YNwYhzLlad9CFU`, para `sftp_syntha0001` em `192.168.1.101:2223`. A host key observada coincidiu com o fingerprint apresentado pelo Dashboard. O sshd registou `Accepted publickey` para a chave.

O primeiro upload em `/site` foi corretamente recusado: essa pasta é root:root `0755`. Não alterei permissões. O caminho de escrita preexistente `/site/uploads` é propriedade de `sftp_syntha0001:sftp_syntheta_site`, modo `0700`; usei-o para o ensaio. O ficheiro sintético de 41 bytes foi enviado e descarregado por OpenSSH/SFTP, com SHA-256 igual nos dois lados: `AA2B2146B4ADFAA1F5A2280386A0CAA45DA114C047C2ECA24780E9C3C9D2FC47`. A navegação `cd /../../../../` permaneceu em `/`; a listagem da raiz do jail mostrou apenas `/site` e a tentativa de listar `/etc` devolveu `not found`. O ficheiro foi removido por SFTP e a sua ausência foi confirmada no CT.

Revoguei a chave pela interface oficial. O Dashboard mostra `revoked`, o ficheiro do AuthorizedKeysCommand foi removido e uma ligação SSH independente com a chave terminou em `Permission denied (publickey)`, saída 255. O journal registou `AuthorizedKeysCommand ... failed` e `Failed publickey`, já sem `account is locked`, confirmando que o teste chegou à validação da credencial revogada. A chave privada e os ficheiros locais temporários foram eliminados após a validação.

Os serviços do agente e sshd de `synthetic-a` e `demo6-dev` permaneceram `active`. Não houve alteração ao sshd, aos listeners, ao jail do demo6, aos sites comerciais ou às permissões do alojamento sintético além da mudança do hash da conta indicada. Não foi necessária uma nova wheel ou alteração do plugin.

**Rollback:** pelo wrapper autorizado, executar `chpasswd -e < /var/backups/47flare-sftp-synthetic-a-auth/sftp_syntha0001.shadow-before-20261128T070935Z` no CT 47001. Isto restaura o sentinel de bloqueio original apenas para `sftp_syntha0001`; não altera outros utilizadores. Não existe backup de sshd porque nenhum ficheiro de configuração SSH foi alterado.
