# 47Flare Mission Control MCP

Servidor MCP oficial Python SDK, separado do Core. Expõe cinco ferramentas read-only; identidade, emissão de tokens, autorização e leitura dos recursos continuam sob autoridade do Core.

## Estado

Implementação M2 em integração autorizada no Mission Control DEV. O endpoint público previsto é `https://mc.47flare.com/mcp`; consultar o estado de publicação e os testes reais no runbook [M2 DEV deployment/rollback](../../docs/core/MCP_M2_DEV_DEPLOYMENT_RUNBOOK.md). A integração só é considerada operacional depois dos testes OAuth Google e cliente MCP externo descritos nesse runbook.

## Ligar um cliente MCP

Num cliente MCP que suporte Streamable HTTP e OAuth 2.1 com descoberta de metadata e PKCE S256:

1. Adicionar um servidor remoto Streamable HTTP no endpoint `https://mc.47flare.com/mcp`.
2. Iniciar a ligação e deixar o cliente descobrir RFC 9728 Protected Resource Metadata e RFC 8414 Authorization Server Metadata; completar DCR RFC 7591.
3. Na janela do browser aberta pelo cliente, autenticar pelo percurso normal do Mission Control e aprovar o consentimento `mcp:read` para as contas pretendidas.
4. Confirmar que a lista contém apenas `current_identity`, `available_accounts`, `available_services`, `effective_permissions` e `authorized_resources`.

Não configurar secrets no cliente. O OAuth client é público e usa Authorization Code + PKCE S256; a credencial privada de introspection existe apenas entre os serviços Core e MCP. O endpoint não autoriza operações de escrita.

## Configuração do serviço

O processo MCP requer `MCP_PUBLIC_URL`, `MCP_CORE_URL`, `MCP_OAUTH_ISSUER` e `MCP_INTROSPECTION_SECRET` via secret manager do ambiente; os URLs têm de ser HTTPS e o segredo tem pelo menos 32 caracteres. `MCP_BIND_HOST` e `MCP_BIND_PORT` são opcionais. A verificação de Host permite apenas o hostname público de `MCP_PUBLIC_URL`; `MCP_ALLOWED_ORIGINS` pode acrescentar origens HTTPS explicitamente autorizadas, separadas por vírgulas. Não imprimir valores destas variáveis nem incluí-los em documentação ou logs.

O Core requer `CORE_EXTERNAL_OAUTH_ISSUER` e `CORE_MCP_INTROSPECTION_SECRET`; `CORE_MCP_RESOURCE_URI` pode substituir o resource URI derivado. Sem a configuração, as rotas OAuth não são registadas.

## Validação local

Com o ambiente Python do repositório:

```powershell
$env:PYTHONPATH = 'plugins\mission_control_mcp\src'
python -m unittest tests.test_core_external_oauth plugins.mission_control_mcp.tests.test_server -v
```

Os testes cobrem PKCE, consentimento, refresh concorrente/reutilização, expiração, limpeza/retenção, revogação, alterações de permissões durante sessão, isolamento entre contas, logout de cliente, contexto Superadmin, migração SQLite, rate limits, registo das cinco ferramentas e validação issuer/audience/scope/expiração pelo resource server. O cliente OAuth independente do MCP Python SDK executa discovery, DCR, PKCE, retry, `tools/list` e `tools/call` sobre HTTP Streamable real com o servidor MCP. Um teste de integração adicional executa o Authorization Server e o adapter Core reais do checkout através do cliente MCP oficial com stores de identidade sintéticas. Nenhum destes testes prova o estado do ambiente DEV nem substitui ensaios com clientes comerciais específicos.

## Limitações e segurança

- A especificação MCP de 2026-07-28 prefere CIMD ao DCR. CIMD fica desligado até a revisão Atlas aprovar um resolver metadata com prevenção SSRF; SDKs que mantêm fallback DCR já são suportados.
- Limites atuais por IP e IP/cliente: DCR 8/min, 32/h; autorização 20/min, 80/h; token/refresh/revogação 30/min, 120/h; introspection/ferramentas 120/min, 480/h. Limites de corpo e retenção estão no contrato OAuth Core.
- Nunca disponibilizar o segredo de introspection a clientes externos.
- As ferramentas `available_services`, `effective_permissions` e `authorized_resources` requerem `account_id`; `authorized_resources` requer também `resource_type` e `permission` que existam no catálogo Core.
- Escritas, notificações, criação, edição e administração estão fora do âmbito e não são expostas.
