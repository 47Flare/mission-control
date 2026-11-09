# G45-F — Core Identity & Authentication

## Base e entrega

- Base congelada confirmada: `67ed73b2ad04d74a37f0a752ff9585bd24207788` (`integration/g44-loader`).
- Branch: `feature/g45-core-identity`; worktree exclusiva `worktrees/integration-bo-g45-forge`.
- Commit G45-F: a registar depois da validação final.
- Sem push, publicação, CTs, dados reais ou contacto com Google.

## Responsabilidades extraídas

- `auth.py` deixou de decidir identidade a partir de um mapping de userinfo e deixou de executar o callback Authlib diretamente. Constrói um `CoreOAuthFlow` uma vez, através de `CoreServices`, e as rotas públicas existentes chamam `start`, `callback` e `logout` desse serviço.
- `core/legacy_identity.py` concentra o resolver do host legacy: os clientes continuam a ser ligados por `clients.bind_google`; o superadmin continua protegido pela allow-list de email e pelo ficheiro de subject já existentes.
- `core/authlib_google.py` continua a ser a fronteira de protocolo Authlib. Recebe state/nonce do Core, chama `authorize_redirect`, usa `authorize_access_token` para a validação Authlib do ID token e só emite `VerifiedOAuthIdentity` depois de verificar tipo e coerência de issuer, audience, subject, nonce e email verificado.
- `core/oauth.py` passou a exigir `client_id` em `VerifiedOAuthIdentity.audience`, além de issuer, nonce, subject e email verificado. Falha técnica do resolver é auditada e sanitizada como `identity_service_unavailable`, separada de identidade não autorizada.
- `core/session_lifecycle.py` é o lifecycle usado pelo callback Core e mantém o writer legacy existente; logout é orquestrado pelo Core após a validação CSRF do handler público.

## Matriz antes/depois

| Área | Antes | Depois | Autoridade preservada |
|---|---|---|---|
| Início OAuth | `auth.py` gerava nonce e chamava Authlib diretamente | Core cria state/nonce e chama provider Authlib injetado; Authlib guarda o mesmo state/nonce e URL operacional | Authlib continua a validar/bindar state de callback; URL callback inalterado |
| Callback | `auth.py` lia mapping de token, fazia binding e escrevia sessão | `CoreOAuthFlow` valida state, code, claims, resolução, lifecycle e auditoria; `auth.py` mantém apenas redirecionamentos/seleção de conta e mapeamento HTTP | Authlib valida criptografia/OIDC; `clients.py` liga identidade de cliente; allow-list/file mantém subject de admin |
| Claims | `auth.py` consumia `userinfo` diretamente | `VerifiedOAuthIdentity` tipado, audience obrigatório e recusa de mappings genéricos | Sem identidade ou permission store novo |
| Sessão | Rotas chamavam lifecycle diretamente após decisões locais | `CoreOAuthFlow` estabelece/invalida através do serviço de lifecycle partilhado | `HostSessionLifecycle` e writer legacy do G44 |
| Seleção de conta | `clients.py` fazia binding, consulta de contexts, seleção e rotação CSRF | Após callback Core, o handler usa `clients.current_user`, `user_contexts` e `set_user_context` existentes | Mesmas transações e checks de membership/delegação |
| Logout | Handler CSRF chamava `sessions.invalidate` | Handler mantém CSRF e chama `CoreOAuthFlow.logout` | Mesma sessão assinada e rotação CSRF |
| Falhas/auditoria | Callback tinha logger de exceções e verificações locais | Core emite start/login/logout/falhas pela interface `AuditSink`; handler conserva resposta HTTP legacy sanitizada | O sink atual `LegacyAudit` regista apenas evento e nomes de campos; não é auditoria operacional durável nem fornece correlação por request |

## Implementações partilhadas e dependências removidas

- Rotas legacy e hosts modulares usam a mesma classe `CoreOAuthFlow`, o adapter `AuthlibGoogleProvider`, `VerifiedOAuthIdentity` e `HostSessionLifecycle`.
- O fluxo legacy fornece `CoreServices.identity`, `.sessions` e `.audit` através da composição Core; não cria outro gestor.
- Removidos de `auth.py`: leitura de token, decisão admin/client, binding Google direto, escrita local do ficheiro de subject e chamadas diretas a `google.authorize_access_token`/`authorize_redirect`.
- Removidas as decisões OAuth específicas do callback; os únicos ramos restantes tratam destinos permitidos, contexts existentes e respostas públicas.
- URLs públicas `/dashboard/login/google`, `/dashboard/client/login/google` e `/auth/google/callback` mantidas.

## Testes e prova de reutilização

- Testes dirigidos: **88 passaram**.
- Suite completa: **655 passaram, 17 skipped**, zero falhas (`python -m unittest discover -s tests -p 'test_*.py'`).
- `tests/test_callback.py` percorre o início e callback legacy através do `CoreOAuthFlow` partilhado e do adapter Authlib injetado, com state/nonce/audience sintéticos e sem rede.
- Inclui claims com issuer/audience/nonce inválidos, replay, state expirado/inválido, store/provider/resolver indisponível, falha parcial/rollback de sessão, logout, renewal/expiry, CSRF, troca de conta, delegação revogada e isolamento entre clientes nos testes Core/legacy existentes.
- A resposta fake do teste substitui o método Authlib de troca; não prova assinatura criptográfica real. O comportamento criptográfico é delegado a `authorize_access_token` do Authlib e não foi exercitado contra Google.

## Limitações e bloqueios

- OAuth Google não é declarado operacional validado. Nenhum contacto Google ou credencial real foi usado.
- O callback agora usa duas verificações do mesmo state no mesmo cookie assinado: state/nonce Core (hash + expiração de 3600s) e o binding interno Authlib (expiração interna de 3600s). Ambos recebem valores idênticos. O consumo num cookie assinado não é revogação server-side atómica entre pedidos concorrentes; a implementação Authlib anterior também guardava state no cookie. Não se criou store paralela nem alteração de esquema.
- Authlib permanece configurado no bootstrap porque os segredos/configuração operacionais e as URLs não foram movidos. A lógica funcional do fluxo e resolução está no Core.
- Resolução de clientes pode criar/claim identidade através do caminho já existente de `clients.bind_google`; não foram mudadas as suas regras/tabelas.
- Revogação de sessões/cookies e permissões continua dependente das revalidações existentes em `clients.py` e das políticas dos módulos; não foi criada revogação process-local.

## Instruções de integração

1. Cherry-pick o commit G45-F apenas sobre a base G44 congelada `67ed73b2ad04d74a37f0a752ff9585bd24207788`; sem merge automático.
2. Ficheiros alterados: `auth.py`, `core/authlib_google.py`, `core/legacy_identity.py`, `core/oauth.py`, `core/lab_auth.py`, `tests/test_callback.py`, `tests/test_core_host_adapters.py`, `tests/test_core_identity_oauth.py` e `docs/core/G45-F-REPORT.md`.
3. O contrato público `VerifiedOAuthIdentity` ganhou campos opcionais tipados `audience`, `email` e `hosted_domain`; o `CoreOAuthFlow` requer audience contendo o `client_id`. Atualizar providers Core para preencher audience.
4. Não alterar `core/plugin_distributions.py`, Loader, shell, templates ou packages especializados; nenhum foi alterado nesta missão.
5. Preservar as duas validações do state/nonce até validação OAuth dedicada provar uma estratégia única com as mesmas garantias de expiração, replay e binding.
