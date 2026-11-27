# MC-SERVERS-SYNC-02 — sincronização das relações Registry

## Causa reproduzida

O Resource Registry v1 exige que os dois recursos estejam ativos no momento de `relate`. Um anfitrião pode continuar referenciado pelo inventário local sem ter uma intenção pendente que volte a publicá-lo; se o Core o marcar `stale`/`unavailable`, a criação do alojamento publica o próprio alojamento, mas a relação é recusada com `ResourceRegistryDenied: resource_relation_not_authorized`.

O teste de integração reproduz esta condição com um servidor e alojamento sintéticos, usando `SQLiteResourceRegistry` e a validação efetiva do Core. O Registry recusa a relação antes da correção.

## Correção

Antes de criar relações dirigidas a servidor, VM ou container, o plugin revalida o anfitrião com `context.resources.resolve_service_id` e `context.resources.register`, após validar estado ativo e associação explícita à conta. O checkpoint local recebe o ID/revisão atuais sem apagar intenções de outbox concorrentes. A própria relação só limpa a outbox depois de `relate` e do checkpoint persistirem.

O mesmo caminho é usado para relações diretas de instâncias, diretórios e serviços de bases de dados com anfitriões. Recursos inativos ou sem associação autorizada falham fechadamente e mantêm a outbox pendente. `register` e `relate` idempotentes permitem recuperar respostas perdidas sem duplicar recursos ou relações.

Falhas de `relate` são encapsuladas para os logs administrativos conterem apenas classe e código validados. Mensagens livres, credenciais, tokens e payloads não são registados. A interface continua a mostrar `pending` enquanto a relação não estiver confirmada.

## Validação e publicação

- A suite `test_servers_manager` valida 45 testes, incluindo a reprovação de relação com anfitrião stale, retry, checkpoint, sincronização idempotente e revogação.
- Wheel 1.5.6: `47flare_servers_manager_plugin-1.5.6-py3-none-any.whl`; SHA-256 `a8d06ca3d64683d150f36d50e7a7df5a37eed99616a9a1d5ef8808e63cd0b065`. Instalação limpa, entry point/factory, manifesto 1.5.6, `pip check` e `plugin-dev.ps1 verify` passaram.
- O deploy host-owned foi tentado para 1.5.5 e repetido para 1.5.6, mas parou no preflight: `dev/standalone_plugin_deploy.py` da worktree MC-DEVOPS-01 tem SHA-256 `d0955d23de47d0635dbc84a402e9b71bcfd7f450475c0733baab73b6ec346c5c`; `/usr/local/sbin/47flare-plugin-deploy.py` no CT 47000 tem SHA-256 `4fd44e2c76aedf7e15989a07b4fd054676ec29c6787d4951ced2ceda7fef49dc`. O branch público MC-DEVOPS-01 consultado (`9744f2a`) mantém o mesmo helper local e não resolve a divergência. O executor recusou ambas as tentativas antes de transferir a wheel, parar serviços ou instalar. Estado DEV final: Servers Manager 1.5.4 Desired=Applied, Core/worker ativos e health 200. A instalação 1.5.6 fica pendente até o responsável pelo MC-DEVOPS alinhar e publicar o helper oficial; não contornar a validação de hash.
