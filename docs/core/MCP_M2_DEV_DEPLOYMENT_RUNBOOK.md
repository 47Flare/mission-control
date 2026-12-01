# Mission Control MCP M2 — preparação de deployment e rollback DEV

**Estado:** integração DEV autorizada pelo proprietário. O Core deve ser promovido apenas pelo MC-DEVOPS-CORE-01; o processo MCP, segredo e rotas Caddy usam os helpers host-owned limitados descritos abaixo. Não publicar em produção.

## Limite do procedimento existente

O comando `dev/plugin-dev.ps1 deploy` instala wheels de plugins e não é usado para publicar alterações Core. A integração M2 usa o promotor Core oficial para overlay seletivo; `deploy/mcp/host_runtime.py` instala somente o serviço MCP separado, numa venv dedicada e offline, com lock SHA-256; `deploy/mcp/caddy_routes.py` só altera os vhosts allowlisted `mc.47flare.com` e `core.47flare.com`. Os helpers recusam concorrência e preservam backups/rollback. Não instalar dependências na venv partilhada do Core.

## Pré-condições para abrir uma janela DEV

1. Confirmar branch/commit final, worktree limpa e push normal; manter a branch original `integration/mission-control-mcp-m2-core-auth` sem reescrita.
2. Executar `dev/core-release.ps1 -Action status`; passar à publicação somente se release esperada, health Core/Gateway e os oito Desired=Applied continuarem iguais ao preflight.
3. Promover as cinco alterações `core/` por overlay seletivo, usando o commit de integração e `ExpectedCurrent` lido imediatamente antes da operação.
4. Registar estado de saúde e composição atual pelo status oficial. Confirmar backups/rollback do release Core e disponibilidade da release MCP anterior; não guardar dados OAuth numa SQLite Core existente nem restaurar backup antigo sobre dados mais recentes.
5. `host_runtime.py configure` gera segredo aleatório no CT 47000 e grava-o em dois EnvironmentFiles root:root, mode 0600. O segredo não é argumento, output, artefacto ou conteúdo Git. O Core recebe um drop-in dedicado; o MCP recebe uma unit dedicada e bind privado em `192.168.1.100:18771`. A configuração é validada por igualdade sem revelar valores.
   - As sondas do Core usam a origem HTTPS pública `https://mc.47flare.com`; não sondar o upstream interno HTTP diretamente, porque `TrustedHttpsProxy` aceita tráfego somente do proxy de confiança com o encaminhamento HTTPS efetivo.
   - Após restart, as sondas aguardam por respostas transitórias 0/502/503/504 durante um período limitado; respostas estáveis como 404 continuam a provocar rollback imediato.
   - Core: `CORE_EXTERNAL_OAUTH_ISSUER`, `CORE_MCP_INTROSPECTION_SECRET`; opcional `CORE_MCP_RESOURCE_URI`.
   - MCP: `MCP_PUBLIC_URL`, `MCP_CORE_URL`, `MCP_OAUTH_ISSUER`, `MCP_INTROSPECTION_SECRET`; opcional `MCP_BIND_HOST`, `MCP_BIND_PORT`, `MCP_ALLOWED_ORIGINS`.
   - Os dois segredos de introspection têm de ser o mesmo valor e ter pelo menos 32 caracteres. `MCP_PUBLIC_URL` tem de ser HTTPS e apontar para o resource URI anunciado pelo Core. Permitir apenas o Host público correto; configurar origens adicionais apenas para clientes browser aprovados.
6. Manter as cinco ferramentas read-only. Não ativar configuração ou distribuição que introduza ferramentas de escrita.

## Construir e verificar o package MCP

O wheel tem build reprodutível em ambiente isolado; a dependência MCP fica exatamente fixada em `mcp==2.3.0`. Na raiz da worktree, com os build requirements aprovados já instalados:

```powershell
$pythonExe = Join-Path (Get-Location) '.venv\Scripts\python.exe'
& $pythonExe -c "import importlib.metadata as m; assert m.version('setuptools') == '84.2.1'; assert m.version('wheel') == '0.48.0'"
$env:SOURCE_DATE_EPOCH = '1704067200'
$wheelOut = Join-Path $env:TEMP 'mission-control-mcp-wheel'
New-Item -ItemType Directory -Force $wheelOut | Out-Null
Push-Location plugins\mission_control_mcp
& $pythonExe -m pip wheel --no-index --no-deps --no-build-isolation --no-cache-dir --wheel-dir $wheelOut .
Pop-Location
Get-FileHash -Algorithm SHA256 (Get-ChildItem $wheelOut -Filter '*.whl').FullName
```

Guardar o wheel e digest no staging privado ignorado pelo Git. `deploy/mcp/build_bundle.py` confirma commit/branch limpos, wheelhouse completa e cada SHA-256 de lock antes de produzir o bundle determinístico. A instalação cria uma venv versionada, instala offline com `--require-hashes`, executa `pip check` e o healthcheck privado, e só então troca `mcp/current` atomicamente.

## Ordem de promoção proposta (a executar apenas pelo procedimento Atlas)

1. Guardar estado atual e obter backup pelo promotor oficial; verificar lock/concorrência, release Core, serviços/worker ativos, health e composição.
2. Promover apenas os cinco ficheiros Core M2 por MC-DEVOPS-CORE-01, sem substituir a release por checkout completo; confirmar rollback e que a composição não mudou.
3. Executar `host_runtime.py configure`, que guarda configuração+backup e reinicia Core uma vez; confirmar health e discovery OAuth publicamente.
4. Construir o bundle com `build_bundle.py`, transferi-lo por SCP autenticado ao staging CT47000, verificar o hash no node e CT, instalar via `host_runtime.py install`; serviço fica privado em `192.168.1.100:18771`.
5. Enviar e executar `caddy_routes.py apply` somente no CT47001; cria backup dos dois vhosts allowlisted, valida Caddy, faz reload e confirma Core/Gateway e 401 MCP com metadata.
6. Verificar health, TLS, Host, metadados, service/worker/composição e logs sanitizados. Confirmar cliente externo independente com Authorization Code + PKCE S256 + DCR.
7. Interromper antes de afirmar E2E até haver login Google real, consentimento, cinco ferramentas, permissão Superadmin/cliente, isolamento A/B, revogação e cliente MCP independente. Requer interação humana apenas se o navegador Google pedir autenticação/consentimento.

## Matriz E2E para DEV

| Área | Passo/resultado esperado |
|---|---|
| Descoberta | Cliente sem bearer recebe 401 e segue RFC 9728 → issuer → RFC 8414; resource e issuer são exatos. |
| Login/consentimento | Login Google reutiliza identidade Core existente; state e PKCE S256 são aceites; recusa/CSRF/state/verifier incorretos não emitem tokens. Consentimento mostra cliente, todos os URIs de callback registados, scope read-only e apenas contas autorizadas; callback não registado é recusado. |
| Cliente normal | `tools/list` mostra só as cinco ferramentas. Conta A acessível; conta B fora do consentimento recebe 403. |
| Multi-account | Consentir A+B lista somente A+B; remover membership de B durante a sessão torna B indisponível no pedido seguinte. |
| Superadmin | Sem contexto não obtém acesso implícito; cada conta requer consentimento explícito e autorização administrativa atual. |
| Revogação | Logout/invalidação de sessão, remoção de grant, revogação de access token e reutilização de refresh impedem a chamada seguinte sem desconectar/reiniciar o cliente MCP. |
| Refresh concorrente | Uma renovação pode concluir; o replay concorrente revoga a família inteira e todos os novos tokens falham na introspection seguinte. |
| Abuso | DCR/token/authorize/revoke/introspection/tools recebem 429 nos limites documentados; payloads acima de 8/16/32 KiB são recusados; IP/client distinto tem bucket independente. |
| Read-only | `tools/list` não inclui operações mutáveis; chamada inventada é negada e nenhuma escrita é observada nas stores Core/plugins. |
| Dados/observabilidade | Logs e eventos não contêm bearer, refresh, code, verifier, cookies, state, email ou conteúdo de recurso; auditoria contém evento e referências pseudónimas. |
| Compatibilidade | Executar em pelo menos um cliente externo MCP aprovado pelo Atlas além do teste MCP Python SDK. Registar versão do cliente, versão do protocolo, discovery, login, renovação, revogação e erros observados. |

Usar identidades/contas DEV designadas para teste e dados não sensíveis. Não usar fixtures locais como prova do Core real. Guardar os resultados e SHA/release no relatório central após a revisão e a janela autorizada.

## Rollback preparado

1. Pelo procedimento host-owned confirmado, retirar primeiro a rota pública e parar o serviço MCP. Não fazer stop/restart direto por shell.
2. Desativar `CORE_EXTERNAL_OAUTH_ISSUER` (issuer vazio) e reverter o Core para a release predecessora via promoter oficial; manter a base OAuth privada intacta e fora da rota. Confirmar health, plugins/composição e login normal.
3. Não repor a SQLite de OAuth/Core de um backup antigo sobre atividade mais recente. A base OAuth usa schema aditivo; a release antiga não deve carregá-la nem abrir rotas OAuth quando o issuer estiver vazio.
4. Revogar/rodar o segredo Core–MCP no secret manager segundo a resposta a incidente do Atlas. Se for necessário invalidar todos os grants após reativação futura, exigir um mecanismo de revogação em massa auditado antes da primeira promoção; não editar SQLite manualmente.
5. Confirmar que o endpoint público MCP não responde, que OAuth Core está ausente/desativado, e que Core health/autenticação normal estão restaurados. Registar release anterior, causa, evidência e decisão sobre dados OAuth retidos.

## Ligação de cliente externo

Configurar no cliente um servidor remoto **Streamable HTTP** em `https://mc.47flare.com/mcp`. O cliente tem de implementar OAuth 2.1 Authorization Code, PKCE S256, Protected Resource Metadata, Authorization Server Metadata e DCR RFC 7591. O cliente abre a página do Mission Control para Google login e consentimento explícito; o utilizador seleciona apenas as contas que pretende autorizar. Não inserir tokens nem segredos manualmente. O scope concedido é `mcp:read`; o Core revalida identidade, sessão, permissões e conta em cada ferramenta.

As únicas ferramentas publicadas são `current_identity`, `available_accounts`, `available_services`, `effective_permissions` e `authorized_resources`. Todas são read-only. OAuth client e tokens persistem no estado privado do Core; revogação ocorre pelo endpoint OAuth de revogação ou pela revogação de sessão/grant no Core.

### RFC 9207 e limpeza dos clientes de validação DEV

O Authorization Server anuncia `authorization_response_iss_parameter_supported: true` e acrescenta `iss` igual ao issuer canónico configurado em todas as respostas OAuth de autorização redirecionadas ao cliente, incluindo `access_denied`. O `state` validado é preservado. Os clientes devem comparar `iss` com o issuer descoberto antes de trocar o código.

Para rever e limpar um cliente MCP de validação, um Superadmin autenticado com autorização `admin:core` abre `/dashboard/admin/core/mcp-oauth-test-clients`. A página lista apenas clientes DCR cujo nome começa por `47Flare MCP DEV validation`; a ação POST exige CSRF e revoga o cliente, todos os access/refresh tokens e códigos de autorização associados. Os grants ficam imediatamente inutilizáveis (a introspection/ferramentas devem responder 401). Os registos revogados/consumidos e hashes são retidos para auditoria e prevenção de replay; não se apagam linhas da base OAuth nem se altera a SQLite operacional manualmente. Clientes normais que não tenham esse prefixo não podem ser revogados por esta rota.

Interoperabilidade: usar Streamable HTTP para `https://mc.47flare.com/mcp`. O servidor anuncia Authorization Code + PKCE S256, DCR RFC 7591 e scope `mcp:read`; o fluxo não requer segredo inserido manualmente pelo utilizador. No ChatGPT, adicionar um servidor MCP remoto com esse URL, escolher OAuth e concluir o login/consentimento no Mission Control; a disponibilidade da opção de ligação MCP remota depende do plano/workspace e das capacidades de conector MCP ativadas. Outros clientes devem suportar MCP Streamable HTTP, descoberta RFC 9728/RFC 8414, OAuth Authorization Code + PKCE S256, `resource` RFC 8707, validação RFC 9207 e DCR. Não exigir uma implementação proprietária de fornecedor.

## Limites da prova

Testes sintéticos e health 200 não comprovam login Google/consentimento/isolamento real. Registar esses resultados separadamente após cliente externo real; não declarar missão concluída até a prova ponta-a-ponta estar feita.

## Registo da publicação DEV — 2026-11-30

Estado observado após a janela de publicação:

- Core ativo: `atlas-mcp-mcp-read-scope-3dac037`. O overlay manteve a release corrente como base e integrou seletivamente o Core M2 e o filtro de recursos autorizados.
- MCP ativo: `mcp-bde35ee`; unit `47flare-mission-control-mcp.service` em estado `active`; o healthcheck privado é executado por `ExecStartPost` no ambiente da própria unit.
- Bundle instalado: SHA-256 `f535ec35853632bc16684bf3470ac896a9fafb3b662078f6479c909bfc3b7b39`; dois builds determinísticos produziram o mesmo digest. `pip check` não encontrou dependências quebradas.
- Caddy foi validado e recarregado através do helper allowlisted. O backup é `mcp-caddy-20261130T042903Z-8dca38fd`.
- Backups MCP: configuração Core/MCP `mcp-host-20261130T040324Z-ccd858d4` e instalação `mcp-host-20261130T042800Z-7e519605`.
- Backups Core: `core-atlas-mcp-m2-core-e890fe3-20261130T033419Z` e `core-atlas-mcp-mcp-read-scope-3dac037-20261130T035534Z`, em `private-backups`; links de rollback correspondentes preservados pelo promotor.
- Verificação operacional final: Core, worker, Gateway Host e Gateway Proxy ativos; health público Core 200 e Gateway 200; os oito plugins Desired=Applied, incluindo SQL Manager 0.7.24.
- Discovery Authorization Server e Protected Resource Metadata respondem 200. O endpoint MCP sem bearer responde 401 com challenge de metadata, como esperado. A publicação está no domínio canónico `mc.47flare.com`.
- Testes da publicação: bundle/runtime/Caddy 15/15; testes OAuth Core 19/19; compilação Python e `git diff --check` passaram. O teste de recuperação de password foi executado separadamente após corrigir uma fixture preexistente: 7/7.

**Estado histórico:** a validação E2E estava pendente nesta data. Esse estado foi substituído pela execução documentada em 2026-12-01 abaixo.

Branch de integração: `integration/mission-control-mcp-m2-dev-20261130`, commit `bde35ee4e9902201896ddb19e6645064e8bfc59e`, confirmado no remoto. A correção de fixture de password está isolada em `fix/mc-password-recovery-test-fixture`, commit `18f034dcdf9edfd11fdaab2b2d4f076cff45e91e`.

### Regressão de consentimento do browser e estado da publicação

Uma nova tentativa real, já autorizada apenas para SQL E2E A/B, reproduziu HTTP 400 no POST de consentimento. O Core chegou ao handler OAuth e `Authlib` rejeitou a repetição dos parâmetros OAuth. A causa é o formulário sem `action`: o browser conserva os parâmetros OAuth do URL na query do POST e também os envia nos campos ocultos. O teste anterior usava POST sem query e não representava esse comportamento do browser.

Correção mínima preparada: o formulário envia para `request.path`, sem query, mantendo os campos ocultos, CSRF e validações OAuth. Regressão adicionada reproduz o POST duplicado (400) e confirma que o formulário com destino explícito conclui o consentimento. `tests.test_core_external_oauth`: 20/20.

Commit publicado: `1e5b6504e9bb84ffa207664e7643829a82a56d37`. A promoção pelo MC-DEVOPS-CORE-01 foi tentada contra a release esperada, mas o helper recusou antes do preflight e antes de criar backup/trocar `current`, porque falta o ficheiro de exclusão mútua existente que o contrato exige: `/run/lock/47flare-plugin-deploy.lock`. Não criei o lock nem usei outro executor. A verificação oficial imediatamente depois confirmou a release `atlas-mcp-mcp-read-scope-3dac037` inalterada, serviços ativos, health 200 e oito plugins Desired=Applied. A correção ainda não está publicada.

Para retomar, o operador host-owned tem de restaurar o pré-requisito do lock global pelo procedimento de manutenção autorizado; depois repetir o promotor oficial, que cria backup e valida health/composição automaticamente. Esta instrução refere-se apenas à promoção histórica de 2026-11-30; a correção foi entretanto publicada e validada, conforme a secção seguinte.

## Resultado E2E MCP — 2026-12-01

Validação executada em DEV com cliente independente baseado no SDK Python MCP, usando exclusivamente a conta sintética A e scope `mcp:read`. O consentimento foi submetido manualmente no browser. Nenhuma operação de escrita foi executada.

- **Release/Core:** `atlas-google-account-switch-922a37b`. Na verificação operacional mais recente, em 2026-12-01, Core, worker, Gateway Host e Gateway Proxy estavam ativos; `PUBLIC_HEALTH` e `GATEWAY_HEALTH` responderam 200. Os nove plugins tinham `Desired=Applied` na mesma composição (`413104177f7c`).
- **OAuth/callback:** DCR e Authorization Code + PKCE concluídos; o callback recebeu `code`, `state` e `iss`, e o cliente validou `state` e issuer. O token exchange foi bem-sucedido.
- **Ferramentas:** `tools/list` expôs exatamente `current_identity`, `available_accounts`, `available_services`, `effective_permissions` e `authorized_resources`. As cinco chamadas foram bem-sucedidas. As contagens devolvidas foram 3 serviços, 34 permissões efetivas e 3 recursos autorizados; não se registaram conteúdos dos recursos.
- **Isolamento:** `available_accounts` devolveu apenas a conta A consentida. Não foi feita uma chamada live usando o identificador da conta B: não havia um identificador B verificado num fixture estreito e não se consultou um diretório global, para evitar aceder a dados fora do âmbito autorizado. A negação de IDs de conta não consentidos permanece coberta por testes locais, não por esta chamada E2E.
- **Renovação/revogação:** a rotação do refresh token foi bem-sucedida. O cliente de teste foi revogado pela página oficial de administração. Uma chamada subsequente com o bearer anterior recebeu HTTP 401. A página confirmou que não existiam clientes OAuth de teste ativos.
- **Encerramento:** o harness terminou e os listeners locais usados no teste foram fechados. Uma tentativa de autorização iniciada automaticamente durante o teardown não foi aprovada nem consentida; após a limpeza oficial continuavam a existir zero clientes de teste ativos.
- **Testes locais do harness:** 10/10 testes passaram depois de corrigir a leitura do envelope estruturado `result` do SDK MCP. Essa correção foi apenas no harness temporário, sem alteração do runtime Core/MCP.
- **Compatibilidade ChatGPT:** ainda não foi configurada nem validada uma ligação ChatGPT. O E2E comprovou interoperabilidade com o SDK Python independente, não com o conector ChatGPT da conta/workspace.

### Estado operacional atual observado

O último `core-release.ps1 -Action status` consultado em 2026-12-01 reportou `atlas-google-account-switch-922a37b`, os serviços Core/worker/Gateway Host/Gateway Proxy ativos, health 200 e nove plugins `Desired=Applied` na composição `413104177f7c`. O endpoint MCP validado é `https://mc.47flare.com/mcp`. A página administrativa confirmou zero clientes DCR de teste ativos após a revogação. Estes dados são um snapshot temporal; voltar a consultar o status oficial antes de uma nova alteração ou promoção.

### Ligação pessoal no ChatGPT

No ChatGPT Web, o percurso oficial atual é **Plugins → + → Add custom MCP server** ([instruções OpenAI](https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt)). Criar uma ligação chamada `47Flare Mission Control (DEV, read-only)`, usar `https://mc.47flare.com/mcp`, selecionar OAuth, rever o aviso e as ferramentas descobertas, e criar a app. Depois iniciar uma conversa, selecionar a app e testar apenas chamadas de leitura. Não colar tokens nem segredos. A interface e a disponibilidade dependem do plano e das permissões do workspace.

**Limite verificado em 2026-12-01:** a conta pessoal do proprietário é ChatGPT Plus. Na sessão Web observada não apareceu `Add custom MCP server`; a documentação OpenAI atual limita ligações MCP personalizadas a Business/Enterprise/Edu e indica suporte read/fetch para Pro, não Plus. Não foi criada app nem ligação OAuth pessoal. Para continuar, usar um workspace Business/Enterprise/Edu com papel admin/owner, ou uma conta Pro elegível que exponha o fluxo read/fetch; não iniciar upgrade ou compra automaticamente. Depois da criação, concluir OAuth no Mission Control e autorizar apenas contas de teste sintéticas para validação. Confirmar que a descoberta mostra apenas `current_identity`, `available_accounts`, `available_services`, `effective_permissions` e `authorized_resources`, e testar em conversa nova. A interoperabilidade já validada é com o SDK Python MCP independente; a validação pelo ChatGPT permanece pendente de acesso ao fluxo de criação suportado.

**Renovação OAuth:** a metadata pública atual anuncia `mcp:read` e o grant `refresh_token`, mas não anuncia `offline_access`. O SDK independente comprovou rotação de refresh token. A orientação OpenAI recomenda que o provider anuncie `offline_access` ou uma capacidade equivalente; confirmar com Atlas se a metadata atual satisfaz o requisito do conector ChatGPT antes de considerar a ligação pronta para uso persistente. Não alterar o contrato Core sem revisão Atlas.

**Teste negativo cross-tenant:** no commit Core `922a37b`, 3 testes locais passaram, incluindo a chamada com identificador sintético `account-b` e consentimento apenas `account-a`, que devolveu 403. Isso valida o comportamento do identificador não consentido no código, mas não é uma prova live com o registo B real. A prova live DEV com o ID exato da conta sintética B continua pendente; não consultar `/api/v1/core/accounts`, snapshots administrativos ou consent screens que enumerem contas para obter o ID. Retomar apenas quando Atlas fornecer o ID exato de B ou uma consulta host-owned que devolva só o registo sintético B.
