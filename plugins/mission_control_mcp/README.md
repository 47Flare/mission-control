# 47Flare Mission Control MCP

Servidor MCP baseado no SDK Python oficial, separado do Core. Mantém as ferramentas base de consulta e prepara tools dinâmicas a partir do catálogo `assistant_actions` autorizado pelo Core; não duplica handlers ou regras de negócio.

## Estado

O adapter dinâmico e o bridge `assistant_actions` estão commitados na branch candidata `feature/mission-control-mcp-operations` em `4830fa9`, mas **não estão aprovados para deployment DEV nem publicados no runtime**. O endpoint DEV existente é `https://mc.47flare.com/mcp`; este candidato não altera o runtime. Consultar o estado operacional M2 no runbook [M2 DEV deployment/rollback](../../docs/core/MCP_M2_DEV_DEPLOYMENT_RUNBOOK.md).

## Ligar um cliente MCP

Num cliente MCP que suporte Streamable HTTP e OAuth 2.1 com descoberta de metadata e PKCE S256:

1. Adicionar um servidor remoto Streamable HTTP no endpoint `https://mc.47flare.com/mcp`.
2. Iniciar a ligação e deixar o cliente descobrir RFC 9728 Protected Resource Metadata e RFC 8414 Authorization Server Metadata; completar DCR RFC 7591.
3. Na janela do browser aberta pelo cliente, autenticar pelo percurso normal do Mission Control e aprovar o consentimento `mcp:read` para as contas pretendidas.
4. No runtime publicado atual, confirmar as cinco ferramentas base: `current_identity`, `available_accounts`, `available_services`, `effective_permissions` e `authorized_resources`.

No candidato da branch, ações qualificadas surgem dinamicamente como `assistant_action__...` quando o Core as declara, o plugin está ativo e a autorização/scopes OAuth atuais permitem a ação. O catálogo não expõe IDs de contas ou recursos. Em tokens com várias contas, a conta ativa é selecionada na página Core autenticada+CSRF e persiste vinculada à família OAuth; o modelo não pode escolher outra conta. Operações de escrita exigem scope adicional, confirmação persistente do cliente na sessão Core e revalidação pelo broker antes da execução. A ferramenta de conclusão só aparece quando o catálogo atual inclui uma ação confirmável. Ações Superadmin por conta/recurso permanecem bloqueadas até a extensão OAuth-bound de Resource Authorization ser implementada e revista por Atlas. Este fluxo ainda não está ativado em DEV.

Não configurar secrets no cliente. O OAuth client é público e usa Authorization Code + PKCE S256; a credencial privada de introspection existe apenas entre os serviços Core e MCP. O Core mantém a decisão de autorização e os scopes por operação.

## Configuração do serviço

O processo MCP requer `MCP_PUBLIC_URL`, `MCP_CORE_URL`, `MCP_OAUTH_ISSUER` e `MCP_INTROSPECTION_SECRET` via secret manager do ambiente; os URLs têm de ser HTTPS e o segredo tem pelo menos 32 caracteres. `MCP_BIND_HOST` e `MCP_BIND_PORT` são opcionais. A verificação de Host permite apenas o hostname público de `MCP_PUBLIC_URL`; `MCP_ALLOWED_ORIGINS` pode acrescentar origens HTTPS explicitamente autorizadas, separadas por vírgulas. Não imprimir valores destas variáveis nem incluí-los em documentação ou logs.

O Core requer `CORE_EXTERNAL_OAUTH_ISSUER` e `CORE_MCP_INTROSPECTION_SECRET`; `CORE_MCP_RESOURCE_URI` pode substituir o resource URI derivado. Sem a configuração, as rotas OAuth não são registadas.

## Validação local

Com o ambiente Python do repositório:

```powershell
$env:PYTHONPATH = 'plugins\mission_control_mcp\src'
python -m unittest tests.test_core_external_oauth plugins.mission_control_mcp.tests.test_server -v
```

Os testes cobrem PKCE, consentimento, refresh concorrente/reutilização, expiração, limpeza/retenção, revogação, alterações de permissões durante sessão, isolamento entre contas, logout de cliente, contexto Superadmin, migração SQLite, rate limits, o catálogo/dispatch Core e a tradução dinâmica MCP. O SDK MCP Python 2.3.0 executa `tools/list` e `tools/call` sobre HTTP Streamable local com um handler descartável. Estes testes não ativam o candidato em DEV nem substituem ensaios operacionais após revisão Atlas.

## Limitações e segurança

- A especificação MCP de 2026-07-28 prefere CIMD ao DCR. CIMD fica desligado até a revisão Atlas aprovar um resolver metadata com prevenção SSRF; SDKs que mantêm fallback DCR já são suportados.
- Limites atuais por IP e IP/cliente: DCR 8/min, 32/h; autorização 20/min, 80/h; token/refresh/revogação 30/min, 120/h; introspection/ferramentas 120/min, 480/h. Limites de corpo e retenção estão no contrato OAuth Core.
- Nunca disponibilizar o segredo de introspection a clientes externos.
- As ferramentas `available_services`, `effective_permissions` e `authorized_resources` usam a conta selecionada por sessão+CSRF no Core; o modelo não fornece `account_id`. `authorized_resources` requer `resource_type` e `permission` existentes no catálogo Core.
- `current_identity` não devolve subject nem IDs de contas; `available_accounts` apenas indica se existe contexto selecionado. A seleção de conta é feita pela UI Core, nunca por enumeração no MCP.
- Para uma sessão Superadmin, o Core exige seleção explícita por família OAuth. A rota candidata `/dashboard/admin/core/mcp-account-context` faz pesquisa por nome exato sob sessão+CSRF e só permite associar uma conta já coberta pelo consentimento ativo dessa integração; não amplia scopes nem consentimento. Clientes com conta única mantêm o contexto de membership existente. A rota e o fluxo de seleção ainda dependem da publicação da alteração Core correspondente.
- O catálogo candidato ainda não foi aprovado por Atlas; scopes de escrita e operação não podem ser publicados antes dessa revisão.
- A decisão sobre confirmation policy para Superadmin e sobre confirmação humana continua pendente; o caminho de aprovação permanece fail-closed.
