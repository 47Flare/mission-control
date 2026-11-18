# Application Gateway Signon — adapter host Resource Registry

**Estado:** implementação local no branch `feature/atlas-sql-signon-host-adapter`; ainda não publicada no CT 47000.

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

## Prova local

`tests.test_core_resource_registry` cobre isolamento entre contas, associação de serviço errada, plugin desativado e projeção de chaves limitadas. A suite local validada nesta branch foi:

```powershell
python -m unittest tests.test_core_resource_registry tests.test_application_gateway tests.test_application_gateway_proxy_runtime
```

Isto não prova listener mTLS, broker, phpMyAdmin ou MariaDB operacionais no CT 47000/47003.
