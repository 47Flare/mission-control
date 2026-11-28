# SQL Manager — Customer Storage Accounting v1

## Contratos

- Plugin Contract 1.0 / Core API 1.1.0.
- Resource Registry v1, através de `context.resources`.
- Service Entitlements através de `core.service_entitlements`.
- Customer Storage Accounting v1, publicado em `atlas-customer-storage-01-scope-a3178ad`.
- Auditoria MC-LOGS-02: o Core regista `customer_storage.measurement_recorded` ao aceitar cada leitura.

## Fluxo

O SQL Manager obtém o `resource_id` canónico de uma base ativa no Resource
Registry. Só reporta após a listagem normal da conta cliente autorizada ou
depois de um `view` administrativo autorizado e revalidado para o recurso
selecionado. A conta e o recurso não são aceites como argumentos do provider:
`context.services.plugin_ports["core.customer_storage"].record(...)` recebe
apenas o ID canónico e a medição; o Core valida propriedade, serviço ativo,
plugin provider, conta e allowlist host-owned.

O valor provém da soma de `DATA_LENGTH + INDEX_LENGTH` em
`information_schema.TABLES` para a base selecionada. Isto representa uso lógico
por tabelas/índices e não a ocupação física total do datadir ou do servidor.
MariaDB documenta que InnoDB/XtraDB pode devolver estimativas, por isso o
provider comunica `state="estimated"` e nunca apresenta esse número como
medição física exata. Cada leitura leva timestamp UTC.

Uma conta sem bases autorizadas não tem medição agregada: a UI apresenta o
armazenamento como indisponível. Um zero só é apresentado quando existe pelo
menos uma base autorizada e o provider mediu explicitamente zero bytes.

Quando existe um limite de armazenamento do serviço em Service Entitlements
(`storage`, unidade `bytes`), o SQL Manager comunica-o como `assigned_bytes`.
Se o limite estiver ausente, inválido ou indisponível, `assigned_bytes` é
`null`. O plugin não inventa limites nem impõe quota de armazenamento.

Se a API `core.customer_storage` ou a sua aprovação host-owned estiver ausente,
a UI SQL mantém-se operacional e o Core conserva a medição como desconhecida.
O plugin não cria ledger, inventário ou armazenamento paralelo. A leitura
individual pode aparecer na ficha da conta com estado `estimated`; a soma
global do Core continua a contar apenas medições frescas `measured`, pelo que
estas estimativas não são confundidas com consumo agregado exato.

## Aprovação host-owned

O catálogo privado do Plugin Manager tem de permitir a porta exata
`core.customer_storage` para o provider `sql-manager`. O manifesto do plugin
não se autoaprova e este patch não altera o catálogo privado nem o Core. A
porta também precisa de estar presente em `context.services.plugin_ports`; sem
isso, a integração falha fechadamente e não grava um valor fabricado.

## Testes

Os testes do plugin verificam o timestamp, o estado estimado, o limite de
serviço, uso exclusivo do ID canónico, contexto A/B, recusa de escrita após
autorização negada e comportamento quando a porta não está aprovada. Os testes
de Core para ledger, allowlist, agregação e apresentação permanecem na suite
do contrato Customer Storage Accounting v1. A validação DEV depende da
aprovação host-owned da porta e de bases sintéticas MariaDB já autorizadas.
