# Mission Control MCP M2 — preparação de deployment e rollback DEV

**Estado:** runbook de preparação; sem autorização para integração ou deployment. A revisão Atlas do contrato Core/OAuth continua obrigatória. Os procedimentos operacionais exatos do release Core e do serviço MCP devem ser confirmados pelo Atlas antes de qualquer execução.

## Limite do procedimento existente

O comando `dev/plugin-dev.ps1 deploy` documentado em [`AGENT_PLUGIN_DEVELOPMENT_AND_DEPLOY.md`](../AGENT_PLUGIN_DEVELOPMENT_AND_DEPLOY.md) instala wheels de plugins aprovadas pelo catálogo. Recusa alterações a dependências, permissões, Resource Registry e capacidades do Core; por isso **não é um procedimento válido para esta alteração transversal do Core**. O package MCP é ainda um processo de serviço independente e não tem hoje um serviço/ingress host-owned documentado nesta worktree. Não substituir estes passos por `pip install`, `systemctl`, SSH ad-hoc, edição de proxy ou escrita direta em stores operacionais.

## Pré-condições para abrir uma janela DEV

1. Parecer Atlas aprovado para os contratos Core/OAuth, migração, consentimento, DCR, política de clientes, auditoria, rate limits, segredo de introspection, callback de login, rollback e processo separado do MCP server.
2. Branch e SHA finais revistos; commits Core e MCP permanecem separados. Só depois da revisão, publicar a branch pelo procedimento Git oficial e integrar na release/Core branch indicada pelo Atlas, sem merge automático para `main`/`develop`.
3. Confirmar no procedimento oficial que o predecessor/release Core ativo corresponde ao SHA base e obter do Atlas o comando host-owned para promover/rollback do Core. Confirmar também o lifecycle/serviço/ingress aprovado para executar o MCP server. Estes comandos são deliberadamente omitidos enquanto não houver procedimento verificável.
4. Registar estado de saúde e composição atual pelo status oficial. Confirmar backups/rollback do release Core e disponibilidade da release MCP anterior; não guardar dados OAuth numa SQLite Core existente nem restaurar backup antigo sobre dados mais recentes.
5. Preparar via secret manager, sem copiar valores para shell history, Git, artefactos ou logs:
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

Guardar o wheel e digest fora do Git. Antes da janela, verificar o wheel num target/venv descartável e executar a suite focada. A repetição local do build com epoch fixo produziu o mesmo digest nas duas árvores limpas; um build posterior do source revisto tem de produzir e registar o digest final novamente.

## Ordem de promoção proposta (a executar apenas pelo procedimento Atlas)

1. Guardar estado atual e obter backup pela ferramenta oficial. Verificar commit predecessor, release Core, services/worker ativos e health antes da mudança.
2. Promover o Core candidato com o mecanismo Core oficial, sem instalar a wheel MCP no runtime Core. A composição inicializa a base OAuth privada e aplica upgrades SQLite transacionais até `user_version=4`.
3. Manter o endpoint MCP fora do ingress público enquanto a verificação Core não estiver pronta. Com configuração OAuth ainda desligada, confirmar health Core e ausência de impacto nos plugins/clientes existentes.
4. Configurar o segredo e issuer por secret manager; reiniciar/promover Core pelo procedimento oficial e validar metadata `/.well-known/oauth-authorization-server`, metadata resource `/.well-known/oauth-protected-resource/mcp` e os limites HTTP.
5. Construir/instalar o package MCP num ambiente virtual dedicado e reprodutível, usando a dependência exata `mcp==2.3.0`, hash do artefacto e procedimento de serviço confirmado pelo Atlas. Não o instalar na venv compartilhada do Core.
6. Publicar o reverse-proxy/ingress apenas pelo mecanismo host-owned aprovado. Verificar TLS, Host permitido, origem necessária e resposta 401 com `WWW-Authenticate`/RFC 9728 antes de entregar o endpoint a clientes.
7. Fazer E2E com um cliente MCP independente do ChatGPT que suporte Streamable HTTP + OAuth Authorization Code + PKCE S256 + DCR. A prova sintética atual cobre o cliente OAuth e o protocolo; não substitui o E2E contra serviços DEV reais.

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

**Bloqueio conhecido:** esta worktree não define a ferramenta de deployment/rollback de Core, o supervisor do processo MCP, o segredo manager, o reverse proxy nem um comando auditado de revoke-all. O Atlas tem de associar este runbook aos procedimentos host-owned antes da aprovação final; este documento não autoriza execução.
