# Mission Control Core 2.0 — fundação e continuidade

## Lifecycle administrativo das contas

O Core Admin schema v7 mantém estado administrativo explícito `setup`/`active`/`recovery` por conta. Apenas contas com estado `active`, utilizador cliente ativo e conta operacional ativa são devolvidas nos contextos de cliente e autorizadas por `AdministrationStore._has_permission()`. A migração local promove contas antigas somente quando encontra um gestor cliente ativo; contas sem gestor ficam em recuperação. Contas criadas sem gestor ficam em setup. O Superadmin pode associar um gestor ativo atomicamente na criação ou adicionar/ativar um gestor depois; só então a conta se torna utilizável. Remover o último gestor ativo de uma conta ativa ou desativá-lo é recusado dentro de transação serializada. O estado é alterado apenas pelos fluxos Superadmin e registado na auditoria. Este incremento local não foi publicado nem aplicado a uma base operacional.

Este documento é a referência de continuidade para agentes que não têm acesso às conversas anteriores. A Fase A estabelece contratos e dados base. O Core continua a ser a autoridade de identidade, sessão, conta e autorização; plugins são extensões opcionais, montadas pelo composition root.

## Arquitetura

- `core/contracts.py`: identidade, sessão, autorização e `PluginManifest`.
- `core/plugins.py`: registo staged, policies por endpoint/método, CSRF e composição de plugins.
- `core/plugin_sources.py`: catálogo fixo do host e carregamento lazy de distribuições verificadas.
- `core/plugin_registry.py`: valida e projeta metadados de `PluginSource` aprovado; não descobre nem importa código.
- `core/plugin_state.py` + `core/plugin_admin.py`: estado desejado/aplicado na próxima composição; não faz hot-unload.
- `core/plugin_lifecycle.py` + `core/plugin_artifact_worker.py`: fila tipada e execução offline de artefactos previamente aprovados. Não aceita caminhos nem comandos do navegador.
- `core/administration.py`: identidades, contas, associações, grants, auditoria, pacotes e serviços Core.
- `core/plugin_permissions.py`: adapter host-owned para revogar grants persistentes em desativação/desinstalação.

Um plugin ausente, inativo ou incompatível não fica montado. O Core permanece funcional sem plugins. O plugin nunca recebe acesso a portas que o host não incluiu na sua allowlist.

## Manifesto do Plugin Registry

Manifesto JSON v1, validado em `core/plugin_registry.py`:

```json
{
  "name": "sample",
  "version": "1.0.0",
  "entrypoint": "sample_plugin:create_plugin",
  "api_min": "1.1.0",
  "api_max": "1.1.0",
  "dependencies": [],
  "features": ["sample.read"],
  "permissions": [],
  "services": [],
  "navigation": [{
    "key": "sample.home",
    "path": "/sample",
    "label": {"pt": "Amostra", "en": "Sample"},
    "permission": null
  }],
  "configuration": [],
  "email_integrations": [],
  "ai_actions": []
}
```

`permissions` pode estar vazio. Nesse caso a rota privada deve usar `core:authenticated`, exigir identidade Core atual e contexto ativo; não recebe permissões administrativas globais. Navegação com `permission: null` é visível apenas após autorização Core `core:authenticated`. Um endpoint que lê ou modifica recursos deve declarar capacidade própria e usar a policy Core correspondente. Para manifestos que declaram o contrato v1, permissões registadas e chaves de navegação no código são verificadas contra o manifesto. `ai_actions` é metadado futuro; não executa IA nem ações.

Só IDs aprovados pelo host entram no registry. Identificadores reservados `admin:*` e `core:*` não podem ser declarados pelo plugin. O manifesto não cria privilégios por si.

## Pacotes, serviços e autorização

- `core_packages` é o catálogo. `core_package_versions` guarda definições imutáveis; uma edição cria a próxima versão.
- `core_account_packages` aponta para uma versão concreta. Uma nova versão não altera atribuições já existentes.
- `core_package_entitlements` define os direitos base da conta por capacidade e tipo de recurso; definições antigas com `capabilities` continuam a significar âmbito global.
- `core_account_services` representa uma associação Core a um serviço declarado, com estado explícito; não executa provisionamento. Um resolver host-owned pode fornecer direitos de conta declarados no manifesto do plugin ativo, sem criar grants individuais.
- `core_user_permission_grants` mantém a permissão Core atual de inventário. `core_plugin_permission_grants` guarda as permissões de plugins separadamente.
- A autorização de cliente verifica identidade ativa, associação, conta ativa, grant individual não revogado, direito da conta e disponibilidade do plugin no Plugin Manager.
- Um override `deny` prevalece sempre. Um override `allow` é uma exceção administrativa ao direito de pacote da conta, mas nunca substitui o grant individual do utilizador. Sem pacote, mantém-se a compatibilidade existente: grants explícitos não ficam limitados por entitlement. Direitos por serviços associados serão ligados através de contrato próprio, sem provisionamento implícito.

Uma remoção de grant atualiza a linha no mesmo SQLite e afeta a próxima autorização. O catálogo de pacote nunca cria grants individuais.

## Ciclo de vida

| Ação | Mecanismo | Efeito |
|---|---|---|
| Instalar | `PluginLifecycleService.submit(action="install")` + worker de artefactos aprovados | Instala numa composição futura; permissões continuam sem grants individuais. |
| Atualizar | `action="update"` com predecessor aprovado | Mantém versão anterior para rollback; estado é aplicado numa nova composição. |
| Desativar | `SQLitePluginStateStore.request_state(enabled=False)` | Regista estado desejado; antes da confirmação chama `PluginPermissionLifecycleService` para revogar grants. Nova composição retira rotas, navegação e permissões ativas. |
| Desinstalar | `action="remove"` | O serviço revoga grants antes de enfileirar a remoção lógica. Dados pertencentes ao plugin são preservados pelo executor/handler do plugin. |
| Reinstalar | `action="install"` depois da remoção confirmada | Não restaura grants revogados; o Superadmin tem de os atribuir outra vez. |

Se o host não fornecer o revogador e o plugin tiver permissões próprias, a desativação falha fechada com 503. Runtime disable/hot-unload não é suportado. O Core só publica uma composição nova depois do CAS confirmar o snapshot de estado.

## Exemplo isolado

`sdk/examples/47flare_core2_reference_plugin/` demonstra manifesto, feature, navegação sem permission própria, endpoint com `core:authenticated` e lifecycle `register/initialize/shutdown`. `sdk/examples/47flare_example_plugin/` demonstra permissões próprias `example:view` e `example:manage` com GET/POST protegidos. Não ativar os exemplos na instância real.

## SQLite standalone e identificação operacional

Não localizar a base de dados por semelhança ou conteúdo. Identificar primeiro o serviço:

```sh
systemctl show 47flare-core-standalone.service \
  -p MainPID -p User -p Group -p WorkingDirectory -p ExecStart -p EnvironmentFiles -p DropInPaths
systemctl cat 47flare-core-standalone.service
readlink -f /proc/$(systemctl show -p MainPID --value 47flare-core-standalone.service)/cwd
```

O processo conhecido corre como `flarecore`, trabalha dentro de `/opt/47flare-core-standalone/releases/<release>/app` e serve `192.168.1.100:18770`. O listener deve ser observado com `ss -ltnp`; consultar a unidade `47flare-core-standalone-firewall.service`. Um timeout para `127.0.0.1` pode ser causado pela firewall e não demonstra que o serviço esteja indisponível. Usar o endereço LAN permitido a partir de um ponto com rota ou validar `https://core.47flare.com`.

Identificar a SQLite seguindo o `ExecStart`, `WorkingDirectory`, ambiente e configuração carregada pelo WSGI da release efetiva. A instância observada usa `standalone.json` para identificar `database`; validar o caminho resolvido e confirmar que coincide com o processo antes de qualquer cópia/migração. Não imprimir `session.key`, ambiente de email ou segredos.

## Publicação DEV e rollback

O standalone é separado do antigo BO (`/opt/47flare-bo`, unidade `47flare-bo-auth.service`). Nunca publicar esta release no BO. A instância standalone é exposta através do vhost existente, que termina HTTPS e encaminha para `192.168.1.100:18770`; não alterar outros vhosts ou serviços partilhados.

1. Verificar branch/commit limpo, testes e dependências; construir a release em diretório imutável em `/opt/47flare-core-standalone/releases/<nome>/app`.
2. Confirmar processo, unidade, drop-ins, configuração e SQLite operacionais.
3. Fazer backup consistente com SQLite Online Backup API (`sqlite3.Connection.backup`) para armazenamento privado. Guardar SHA-256 fora do Git; validar `PRAGMA integrity_check` no backup.
4. Preservar configuração e diretório da release anterior; não alterar `instance`, chaves, mail env ou bases de plugins.
5. Aplicar o DDL aditivo numa transação, validar `PRAGMA integrity_check` e versão do esquema; depois apontar a unidade para a release candidata via drop-in dedicado.
6. Reiniciar apenas `47flare-core-standalone.service`. Validar log Gunicorn, socket TCP no endereço LAN, HTTPS público, login Superadmin e jornada cliente sintética/segura. Não enviar convite real.
7. Se falhar, repor o drop-in anterior, `daemon-reload`, reiniciar apenas o standalone e validar HTTP novamente. Restaurar a cópia SQLite só se não houve escritas posteriores; caso contrário, reconciliar os dados antes de substituir.

O histórico atual contém vários drop-ins cumulativos. Nunca assumir que remover um drop-in mais antigo muda o `WorkingDirectory` efetivo: ler sempre `systemctl cat/show` depois da alteração. Não usar `systemctl active` ou HTTP 200 isoladamente como critério de sucesso.

## Testes desta fundação

```powershell
$env:PYTHONPATH="$PWD\devdata\site-packages;$PWD;$PWD\tests"
$env:CORE_CLIENT_TEST_TMP="$PWD\devdata\tmp"
python -m unittest tests.test_core2_domain_foundation tests.test_core_plugin_registry_contract `
  tests.test_core_plugins tests.test_core_plugin_lifecycle tests.test_plugin_artifact_executor `
  tests.test_g61_plugin_state_composition tests.test_g61_plugin_command_center_e2e `
  tests.test_standalone_identity_evolution tests.test_standalone_client_journey
```

Os testes utilizam SQLite temporária e identidades sintéticas. Nenhum teste pode executar contra a base operacional.
