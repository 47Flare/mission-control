# SQL Manager — integração Atlas DEV (Missão 8)

## Referências normativas revistas

Esta especificação foi alinhada com os contratos existentes nesta worktree em 14-11-2026:

- Plugin Contract **v1.0** e Core API **1.1.0**.
- Resource Registry **v1**, extensão in-process de descoberta, sem API REST.
- Plugin Configuration **v1** e Secret Store do Core.
- Plugin Manager/Plugin Distribution Spec e lifecycle do host.
- Permissões e isolamento de plugins v1.

As referências locais são `docs/core/PLUGIN_AGENT_START_HERE.md`, `PLUGIN_CONTRACT_V1.md`, `PLUGIN_RESOURCE_DISCOVERY.md`, `PLUGIN_CONFIGURATION_V1.md`, `PLUGIN_PERMISSIONS_ISOLATION_V1.md` e `PLUGIN_INSTALL_UNINSTALL_V1.md`. O host continua a ser a autoridade para distribuição, catálogo, associação do serviço, grants e ativação. A declaração `services` do manifesto não cria associação nem concede autorização.

## Port `sql-manager.sql`

O host entrega um objeto Python através de `CoreServices.plugin_ports["sql-manager.sql"]` e aprova a chave em `PluginSource.port_keys` ou no catálogo privado equivalente. A porta não é configuração do browser, nem uma ligação às tabelas Core. O objeto fica no processo Core confiável.

### Interface obrigatória

Implementar ambos os métodos abaixo para uso multisservidor. `account_id` é o `ClientContext.access_account_id` já resolvido pelo Core; não vem do URL/JSON. `server_id` é um ID opaco de servidor devolvido pelo primeiro método, nunca hostname, endereço, user ou endpoint.

```python
class SqlManagerPort:
    def server_ids_for_account(self, account_id: str) -> tuple[str, ...]: ...
    def for_server(self, account_id: str, server_id: str) -> MariaDBAdapter: ...
```

`server_ids_for_account` devolve IDs únicos e não vazios só para servidores que têm, naquela conta, associação ativa ao serviço `sql-manager.sql`, pacote/entitlement e estado operacional permitidos pela política do host. Sem associação elegível devolve `()`; erro do resolver não deve alargar acesso.

`for_server` revalida a mesma associação no momento da chamada e devolve um adapter pronto, limitado a esse servidor e conta. Se a conta ou servidor não estiver autorizado, lança `PermissionError` ou erro sanitizado com código `sql_server_not_authorized`. Se falta configuração/segredo ou o serviço está inativo, falha com `sql_service_unavailable`. Não devolver `MariaDBConfig`: as rotas chamam os métodos de operação no resultado. O adapter tem `config.server_id`, `config.service_id` e um `service_id` igual ao ID da associação ativa para que o plugin registe os recursos no serviço certo.

Para compatibilidade de uma única ligação existe o método legado `for_account(account_id) -> MariaDBAdapter`. O plugin usa-o apenas quando `server_ids_for_account` não existe e a ligação é única. Para integração Atlas, implementar a interface multisservidor acima; `for_account` pode delegar para o único servidor e recusar ambiguidade com `sql_server_selection_required`.

### Métodos de adapter exigidos pelas rotas

O resultado de `for_server` implementa estes métodos síncronos; resultados são dicionários/listas compostos de strings, inteiros, booleanos e arrays, sem segredos:

| Método | Resultado esperado |
|---|---|
| `test_connection()` | `{"status":"ok","server_id":str,"tls_version":str|None,"tls_cipher":str|None}` |
| `list_databases()` | lista de `{"name":str,"server_id":str,"table_count":int,"bytes_used":int,"usage_measurable":bool}` |
| `create_database(name)` | metadados da nova base (`name`, `server_id`, medição); nome sob prefixo atribuído |
| `delete_database(name, confirm_name=...)` | `{"name":str,"server_id":str,"status":"deleted"}`; confirmação tem de ser igual ao nome |
| `list_sql_users()` | lista `{"username":str,"host":str}` limitada ao prefixo/host atribuído |
| `create_sql_user(username, password)` | `{"username":str,"host":str,"status":"created"}`; password nunca é incluída no resultado |
| `rotate_sql_password(username, password)` | `{"username":str,"host":str,"status":"password_rotated"}` |
| `delete_sql_user(username)` | `{"username":str,"host":str,"status":"deleted"}` |
| `get_sql_user_privileges(username, database)` | `{"username":str,"host":str,"database":str,"privileges":list[str]}` |
| `grant_database_access(username, database, privileges)` | mesmo objeto com privilégios efetivos após grant |
| `set_database_privileges(username, database, privileges)` | substitui exatamente o conjunto permitido; lista vazia remove todos |
| `revoke_database_access(username, database)` | mesmo objeto com `privileges: []` |

`list_databases` contém só bases dentro do `database_prefix` daquela atribuição. A quota de bases é aplicada ao conjunto nesse prefixo. Utilizadores ficam restritos por `sql_user_prefix` e `sql_user_host`. Privileges dos clientes são apenas `SELECT`, `INSERT`, `UPDATE`, `DELETE`, `CREATE`, `DROP`, `REFERENCES`, `INDEX`, `ALTER`, `SHOW VIEW` e `TRIGGER`, sobre `database.*`; nunca global, `GRANT OPTION`, utilizadores `root` ou grants para wildcard. O adapter deve voltar a validar o âmbito do utilizador/base em cada operação.

### Erros

Erros operacionais devem expor apenas uma classe sanitizada com `.code` estável, sem SQL, hostname, username de administração, password, chave, passphrase, caminho secreto ou mensagem nativa do driver. O plugin entende, entre outros: `sql_service_unavailable`, `sql_server_not_authorized`, `sql_adapter_unavailable`, `sql_connection_failed`, `sql_authentication_failed`, `sql_tls_verification_failed`, `sql_permission_denied`, `sql_concurrency_limit`, `sql_quota_not_configured`, `database_quota_reached`, `sql_user_quota_reached`, `database_not_authorized`, `sql_user_not_authorized` e `resource_registry_unavailable`. Erros desconhecidos são convertidos em `sql_operation_failed`; não os transportar para respostas/logs.

## Resolução, configuração e segredos

O resolver do host segue esta sequência em cada chamada:

1. Recebe a conta ativa do `ClientContext` do Core.
2. Confirma conta ativa, membership/delegação, associação ativa `sql-manager.sql`, entitlement e grants de autorização aplicáveis.
3. Lista somente os `server_id` ligados a essa associação/conta e autorizados para o ator.
4. Para `for_server`, confirma novamente que o ID pertence à lista elegível e que a configuração SQL do servidor permanece ativa.
5. O resolver host-owned lê segredos da configuração/Secret Store privado do host. Se usar `CoreServices.secrets.get_secret(name)`, o host tem de injetar e autorizar explicitamente esses nomes; não assumir que `context.settings` permite ler nomes que não constam do schema ativo. Nunca os inclui em `MariaDBConfig.__repr__`, Registry, HTML, URL, auditoria ou erro.
6. Constrói `MariaDBConfig` e `MariaDBAdapter` por conta/servidor. O `server_id` é estável/opaco; `service_id` é o ID real da associação `sql-manager.sql` daquela conta.

Campos aceites pelo adapter atual (`MariaDBConfig`):

| Campo | Política |
|---|---|
| `server_id`, `service_id` | IDs opacos/controlados pelo host, máximo 128 caracteres |
| `host`, `port` | endpoint privado aprovado pelo host; portas 1–65535; nunca fornecidos pelo pedido |
| `username`, `password` | credencial de gestão dedicada, não `root`, independente dos utilizadores cliente |
| `ca_file` | path de CA confiável, privado, legível pelo processo; certificado e identidade verificados sempre |
| `database_prefix`, `sql_user_prefix`, `sql_user_host` | namespaces atribuídos sem sobreposição entre contas que partilhem o mesmo servidor; host SQL explícito, não `%` |
| `max_databases`, `max_sql_users` | quotas configuradas, contadas sob lock MariaDB antes da criação; `None` bloqueia criação |
| `protected_databases` | nomes que não podem ser eliminados |
| `connect_timeout`, `read_timeout`, `write_timeout` | segundos, 1–120; predefinições 5/10/10 |
| `max_concurrent` | 1–32 por servidor; predefinição 4, limite compartilhado entre contas no mesmo provider |
| `ssh` | opcional `SSHForwardConfig`; sem ele usa TCP privado direto com TLS |

Credenciais necessárias na configuração host-owned, fora de metadata Registry (os nomes abaixo são convenção interna sugerida ao provider, não novas chaves do contrato Core):

- Credencial de gestão dedicada, por exemplo username `sql-manager.<server-id>.admin_username` e segredo `sql-manager.<server-id>.admin_password` (ou nomes internos equivalentes, desde que estáveis e entregues pelo provider).
- Configuração não secreta por servidor: `server_id`, `service_id`, host/porta MariaDB, CA path, prefixes de base/utilizador, host SQL, quotas, bases protegidas e timeouts/concurrency.
- Para SSH opcional: endpoint SSH, username, fingerprint OpenSSH SHA-256 fixada, chave privada e passphrase em campos Secret Store distintos; host/porta MariaDB de destino configurados no lado confiável. A chave privada é carregada apenas em memória. Sem fingerprint válida ou se mudar, falhar fechado. Não usar `AutoAddPolicy`, agente SSH implícito ou execução de comandos remotos.

### Política de privilégio administrativo

O usuário administrativo do adapter é um principal de automação dedicado, distinto de `root` e de qualquer conta SQL apresentada a clientes. Não é enviado ao browser nem ao phpMyAdmin. Conceder apenas os privilégios de servidor necessários às operações do plugin e restringir rede/origem ao Atlas/provider. O SQL Manager aplica prefixos e verificações por operação, mas esses controlos da aplicação não transformam privilégios globais do MariaDB em delegação nativa limitada ao prefixo. Antes de ativar num host partilhado, o operador SQL tem de rever e aprovar o grant efetivo desse principal e impedir namespaces sobrepostos entre contas. Se o modelo de grants do servidor exigir privilégios globais excessivos, não ativar criação/gestão; não substituir por root.

## TLS, SSH e limites concorrentes

- TLS MariaDB obrigatório em TCP direto e dentro do túnel SSH: CA configurada, validação de certificado e hostname/identidade ativa; ausência/erro de TLS falha fechado.
- `host` MariaDB permanece a identidade TLS também quando o socket de rede é o listener local do túnel.
- SSH só pode abrir canal `direct-tcpip` para o destino MariaDB fixo da configuração. Sem shell/exec, sem destino do pedido. Fingerprint é conferida antes da autenticação.
- Timeout SSH/SQL bounded e fechamento de socket/canais em todas as saídas. Falhas são sanitizadas.
- O provider mantém semáforo compartilhado por `server_id`; requests acima de `max_concurrent` esperam até `connect_timeout` e recebem `sql_concurrency_limit`. Quotas de criação usam lock advisory MariaDB comum ao namespace server/prefix, contando e criando dentro do mesmo lock para evitar corrida entre processos. A instalação precisa suportar `GET_LOCK`/`RELEASE_LOCK`; indisponibilidade bloqueia criação.

## Resource Registry v1 e associações

O manifesto declara apenas tipo `database`, metadata `server_id`, `database_name`, `bytes_used`, `usage_measurable` e nenhuma relação. O plugin regista com `context.resources.register` usando a conta do `ClientContext`, `service_id` da associação ativa do serviço e external ref opaca `server_id:database_name`. Antes de eliminar ou gerir privilégios, resolve o recurso novamente através de `context.resources.get/discover`, exigindo a permission correspondente e conferindo `service_id`, servidor, conta, estado e propriedade. O host deve aprovar o resource type `database` somente quando outro consumidor precisar ler o inventário; isso não é requisito para o plugin registar os próprios recursos. Não criar scope `server`, relation ou endpoint de Servers Manager nesta integração.

## Permissões e CSRF

O host tem de declarar/resolver os grants das permissions do manifesto por pacote/conta/utilizador. As rotas usam:

| Endpoint | Método | Permission |
|---|---|---|
| `/sql-manager`, `/sql-manager/ui`, `/sql-manager/api/databases`, `/sql-manager/users`, `/sql-manager/privileges` | GET | `sql-manager:view` |
| `/sql-manager/admin`, `/sql-manager/admin/diagnostic` | GET / POST | `sql-manager:admin` |
| `/sql-manager/databases`, `/sql-manager/users`, `/sql-manager/users/password`, `/sql-manager/privileges` | POST | `sql-manager:manage` |
| `/sql-manager/databases/delete`, `/sql-manager/users/delete` | POST | `sql-manager:delete` |
| `/sql-manager/privileges` | DELETE | `sql-manager:manage` |

Core reautoriza cada pedido e aplica CSRF central a POST/DELETE. JSON mutável envia `X-CSRF-Token`; não criar exceções ou aceitar tokens em query. A seleção `server_id` só escolhe um elemento da lista permitida que a porta resolve novamente; não altera a decisão de autorização.

## Configuração administrável suportada hoje

Core Configuration v1 suporta apenas campos escalares (`string`, `integer`, `number`, `boolean`, `choice`) e segredos string. Não oferece coleção dinâmica de conexões, CRUD do Secret Store pelo plugin, nem método de escrita em `context.settings`. O manifesto SQL Manager já expõe limites administráveis em `/dashboard/admin/plugins/sql-manager/settings`:

- `sql-manager.max_databases_per_account`
- `sql-manager.max_users_per_account`

São campos por conta aplicados pelo plugin sobre o adapter resolvido. Hosts devem definir ambos; valor ausente no provider/configuração efetiva bloqueia criação. O armazenamento continua sendo apenas medição `bytes_used`; não existe quota imposta de armazenamento.

O que o host precisa fornecer fora do formulário genérico: registos de conexão por servidor e associação conta-serviço-servidor, troca/rotação de segredos, configuração CA/certificados e perfil SSH. A administração desses dados tem de usar o Secret Store/configuração host-owned existente ou um formulário/port aprovado pelo host. O plugin não cria tabela/store própria, não altera diretamente settings e não duplica o Servers Manager.

## Procedimento de catálogo Atlas DEV

Na cópia privada do catálogo usada pelo composition root Atlas DEV, acrescentar a fonte abaixo, adaptando somente os valores do artefacto aprovado. Não editar código/Core, nem aceitar este JSON por HTTP:

```json
{
  "name": "sql-manager",
  "distribution_name": "47flare-sql-manager-plugin",
  "entry_point_name": "sql_manager",
  "entry_point_value": "flare_sql_manager:create_plugin",
  "module_name": "flare_sql_manager",
  "manifest_path": "flare_sql_manager/manifest.json",
  "port_keys": ["sql-manager.sql"],
  "initialize_on_startup": true
}
```

Passos de host, segundo Plugin Manager/lifecycle v1:

1. Rever wheel/código/versão/hash e dependências. Para SSH, instalar `47flare-sql-manager-plugin[ssh]`/Paramiko 5.1.0 em release/venv aprovada; se só houver TCP direto, não instalar extra SSH. A wheel por si só não ativa nem aprova o plugin.
2. Instalar a wheel offline na venv controlada pelo host e adicionar `sql-manager.sql` a `port_keys` da distribuição aprovada.
3. No composition root, construir provider imutável a partir do serviço de associação e Secret Store confiáveis; injetá-lo em `plugin_ports["sql-manager.sql"]`. Não expor Store/API SQL geral.
4. Garantir que o catálogo conta serviço tem serviço ativo `sql-manager.sql` associado à conta. O manifesto não provisiona essa associação. Cada conta só recebe servidores e namespaces efetivamente atribuídos.
5. Resolver permissions do manifesto no package/grants Core: conceder `sql-manager:view` a utilizadores autorizados; `manage` apenas a quem pode provisionar; `delete` apenas a quem pode remover; `admin` apenas a operadores de diagnóstico. `deny` tem precedência. Não conceder grants globais só porque o plugin foi instalado.
6. Não adicionar `resource_read_types`/relations para o próprio fornecedor. Aprovar `database` apenas em fontes consumidoras que precisem descobrir bases. Se o host quiser integração com Servers Manager, requer-se contrato/provider próprio e scope `server` revisto; não é necessário para `sql-manager.sql` e não se deve ler a SQLite privada do Servers Manager.
7. Adicionar as chaves namespaced do manifesto ao `configuration_schema` do source aprovado, aplicar/guardar limites na página Core de settings e preparar segredos/conexões no backend seguro host-owned.
8. Instalar desativado; ativar por Plugin Manager, pedir a nova composição/restart conforme ciclo de vida e verificar estado `enabled`, menu, autorização, CSRF, diagnóstico TLS, uma conta de laboratório e desativação. Preservar release anterior para rollback.

Antes de tráfego de clientes, o administrador MariaDB deve rever grants do principal de automação, teste de revogação/erro, prefixos não sobrepostos e CA/hostname de cada servidor. Nenhum passo nesta especificação executa ações no CT 247.

## Testes e limites

Testes automatizados: `tests/test_sql_manager_plugin.py`, `test_sql_manager_mariadb.py`, `test_sql_manager_users.py`, `test_sql_manager_policy.py`, `test_sql_manager_ssh_transport.py` e `tests/sql_manager_ssh_lab.py` (último exige explicitamente laboratório MariaDB descartável e acknowledgement). O teste real não deve apontar ao CT 247.

Bloqueios reais: (1) Atlas DEV ainda não injetou/aprovou o provider no catálogo privado; (2) configuração v1 não permite CRUD dinâmico de servidor/segredos na página deste plugin; (3) os grants administrativos MariaDB e namespaces por conta precisam de aprovação operacional do host/DBA. Sem os três, o plugin pode ser instalado/testado sem ativar operações reais de escrita.
