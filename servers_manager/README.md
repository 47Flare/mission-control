# Servers Manager — plugin Atlas 1.1.0

Package independente para inventário administrativo de servidores, máquinas virtuais e containers. Compatibilidade: Plugin Contract v1.0, Core API 1.1.0, Resource Registry v1 e contratos administrativos Atlas para diretório/contexto de contas e resolução de associações. A implementação acrescenta funcionalidades à S01 sem alterar os modelos ou os tipos de Registry existentes para servidores.

## Build e instalação

Na raiz deste checkout, com setuptools 84.2.1 e wheel 0.48.0 já disponíveis:

```powershell
$env:SOURCE_DATE_EPOCH='1704067200'
python -m pip wheel --no-index --no-deps --no-build-isolation --no-cache-dir --wheel-dir C:\artefactos\servers-manager .
```

A wheel fornece `servers_manager:create_plugin` no entry point `47flare.core.plugins`. O host aprova catálogo, hash, distribuição e ativação pelo fluxo normal. Instalar em ambiente isolado e correr `pip check` antes da instalação pelo host.

## Modelo de dados

A SQLite privada mantém as tabelas S01 e acrescenta `instances`, `instance_accounts`, `instance_registry_refs`, `instance_registry_relations` e `instance_registry_outbox` (schema 2). Uma instância tem UUID estável, tipo `virtual_machine` ou `container`, nome, identificador externo opcional, estado administrativo, ambiente, SO/tecnologia opcionais, descrição e timestamps. Cada instância tem um único host operacional direto.

VMs podem ter como host um servidor ou outra VM. Containers podem ter servidor, VM ou container. A validação percorre a cadeia completa e rejeita ciclos, tipos de host inválidos, hosts inativos e IDs próprios. Não existe limite artificial de profundidade. Cada associação a conta é explícita; as contas da instância têm de estar associadas ao host, mas não são herdadas. Alterar/arquivar hosts com descendentes ativos dependentes é recusado.

## Resource Registry

Os tipos v1 declarados são `server` (sem alteração ao schema S01), `virtual_machine` e `container`. São declaradas cinco relações: VM-host-servidor/VM; container-host-servidor/VM/container. Os recursos de instância publicam apenas nome, ambiente, estado, SO e tecnologia. Não são publicados identificador externo, descrição/notas, endereços, portas nem fingerprints.

O plugin resolve, por conta, o ID verdadeiro da associação `servers-manager.inventory`, publica o recurso e usa `context.resources.relate` para a relação ao host ativo da mesma conta. Guarda os IDs de recurso e relação por conta e usa outbox recuperável. Na revogação, remove primeiro a relação e depois invalida o recurso; o Registry v1 não propaga revogações automaticamente. Retentativas publicam hosts antes de filhos e revogam filhos antes de hosts. O Registry e a SQLite do plugin não partilham transação distribuída.

O seletor de contas usa `core.account_directory.list_active()` e cada alteração valida IDs com `core.account_context.resolve(account_id)`. Não há cópia local de contas nem leitura da SQLite/Core. Uma relação nunca concede acesso transversal a contas.

## Interface e autorização

As páginas de instâncias fazem parte do mesmo plugin, com PT/EN, layout responsivo, listagem/hierarquia, registo, edição e detalhe. Todas as rotas estão protegidas pelo Core e os handlers confirmam Superadmin; operações POST dependem do CSRF do Core. A navegação declarativa usa `roles: ["superadmin"]`.

Não há ligação a Proxmox, VMware, Hyper-V, KVM, LXC, Docker ou Podman; o campo tecnologia é livre. Não há SSH, API de containers, migração, clusters, HA, descoberta ou monitorização.

## Testes

`tests/test_servers_manager.py` cobre compatibilidade e CRUD S01, validação de host e ciclos, isolamento por conta, tipos/relations do manifesto, aceitação e revogação através da implementação real `SQLiteResourceRegistry`, persistência após reinício do store, autorização Superadmin, CSRF e composição do plugin.
