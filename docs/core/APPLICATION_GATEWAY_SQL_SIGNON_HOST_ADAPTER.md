# Application Gateway Signon — adapter host Resource Registry

**Estado:** implementação no branch `feature/atlas-sql-signon-host-adapter`; publicação operacional do broker e ligação ao phpMyAdmin ainda pendentes.

## Contrato

`core.application_gateway_resource_resolver.HostResourceMetadataResolver` é uma fronteira interna do host. Não é fornecida a `PluginContext`, não é uma API HTTP e não permite leitura direta da SQLite por plugins ou gateways.

O host configura imutavelmente `plugin_id`, `resource_type` e uma lista explícita de chaves de metadata por target. O callback recebe apenas `(account_id, resource_id, service_id)` derivados das claims mTLS de um recibo Gateway já redimido. A cada chamada, o Registry volta a exigir conta, provider, associação de serviço, recurso ativo, provider ativo e epoch corrente. A resposta limita-se a esses identificadores, `status=active` e às chaves de metadata aprovadas pelo host.

Exemplo de configuração host-side para o target SQL Signon:

```python
resolver = HostResourceMetadataResolver(
    resource_registry,
    scope=ResourceMetadataScope(
        plugin_id="sql-manager",
        resource_type="database",
        metadata_keys=("database_name", "server_id"),
        required_metadata_keys=("database_name", "server_id"),
    ),
    active_plugin=lambda plugin_id: plugin_manager.states.get(plugin_id) == "enabled",
)
```

Este resolver apenas prova a propriedade atual e projeta metadados declarados. O host ainda tem de validar `server_id`, namespace da base, serviço/entitlement e configuração privada do MariaDB. O Gateway continua a revalidar autorização em cada pedido e o broker continua responsável por emitir e revogar credenciais SQL temporárias.

## Composição host-owned

`core.application_gateway_signon_host` liga o broker que pertence à distribuição aprovada SQL Manager a quatro recursos host-owned: a composição Plugin Manager aplicada, o Resource Registry, a porta privada de configuração SQL e o Plugin Storage limitado ao namespace `sql-manager`. Não é criada uma rota HTTP de broker no Dashboard e a `PluginContext` não recebe o resolver do Registry nem a configuração administrativa SQL.

O listener separado é iniciado por `python -m core.standalone serve-sql-manager-signon-broker --instance-root ...`. A unidade systemd deve executar como `flarecore`, em endereço privado, com certificado de servidor, CA de clientes e fingerprints distintos para o SignonScript e o Core. A configuração `sql-manager-signon.json` é privada, modo `0600`, e só é ativada depois de a composição aplicada incluir o SQL Manager.

O Core usa `ApplicationGatewayBrokerClient` para revogar leases sincronamente e para chamar a limpeza limitada do endpoint mTLS do broker. Falha de revogação é tratada como negação/outbox pelo Gateway; a limpeza periódica não substitui revogação síncrona. O plugin 0.7.1 expõe `POST /v1/leases/cleanup` apenas ao certificado Core, para a tarefa periódica declarada.

O proxy aceita uma CA privada por target para validar TLS do upstream. A verificação TLS permanece ativa; o ficheiro opcional `target_upstream_ca` apenas seleciona a CA do upstream, não desliga hostname/cert validation. O upstream phpMyAdmin tem de ficar num listener privado com ACL no CT 47003 limitada ao proxy `10.50.0.100`.

O provider SQL expõe `application_gateway_target_ready(...)` apenas como indicador de interface. Este método revalida a conta, o serviço, os entitlements e a configuração do servidor; o host confirma ainda a política Gateway, a sessão atual, a permissão e o recurso no Registry. Um resultado positivo não autoriza o handoff: a rota de lançamento repete as verificações e o Gateway volta a autorizar cada pedido.

Esta documentação e os testes locais não demonstram, por si, que o listener mTLS, a rota Edge, o broker SQL, SignonScript ou MariaDB estejam operacionais no CT. A conclusão exige HTTP real pelo vhost e provas A/B de leitura, negação e revogação no laboratório descartável.

## Prova local

`tests.test_core_resource_registry` cobre isolamento entre contas, associação de serviço errada, plugin desativado e projeção de chaves limitadas. A suite local validada nesta branch foi:

```powershell
python -m unittest tests.test_core_resource_registry tests.test_application_gateway tests.test_application_gateway_proxy_runtime
```

Isto não prova listener mTLS, broker, phpMyAdmin ou MariaDB operacionais no CT 47000/47003.
