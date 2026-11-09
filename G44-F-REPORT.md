# G44-F — Core Host e desacoplamento

## Matriz antes/depois

| Responsabilidade | Antes (G43) | Depois (G44-F) | Dependência restante |
|---|---|---|---|
| Composição Flask/Core | `auth.py` cria o host Core, mas importa a composição legacy, que monta os plugins e initializers | Mantido: composição é staged antes de servir; `auth.py` usa lifecycle Core partilhado | `legacy_dashboard_composition.mount_legacy_dashboard` continua a montar módulos retidos |
| Sessão / CSRF / logout | Transições no adapter legacy; logout no `auth.py`; OAuth Core possuía lifecycle de laboratório próprio | `HostSessionLifecycle` faz establish/renew/invalidate e rotação CSRF; adapter legado herda-o; callback e logout mantêm as mesmas rotas | Escrita de `admin_sub`/`user_id` permanece fornecida pelo host; validade/revogação de utilizador continua em `clients.py` |
| Identidade | Sessão assinada consumida por `clients.py` e `LegacySessionIdentity` | Sem novo store; contrato `Identity` e as mesmas colunas/sessão continuam a autoridade | Bind Google, membership e estado ativo ainda são de `clients.py` |
| Autorização | Middleware em `auth.py`, `clients.py`, `support.py`; adapter Core chama esses serviços | Nenhuma regra duplicada; contrato Core continua delegado às políticas legadas | Callbacks e queries de autorização continuam dependentes dos módulos legacy |
| Seleção de conta / delegações | Handlers transacionais em `clients.py` | Inalterados; Core continua a passar pela política existente | Dependência legacy intencional até extração de domínio validada |
| OAuth Google/Authlib | Cliente Authlib registado no app Flask e invocado diretamente nas rotas | Adapter `AuthlibGoogleProvider` recebe remote injetado; Core OAuth aceita os claims normalizados, sem inicializar Flask/rede | Rotas operacionais usam o callback antigo; Core provider não configurado/ativado por omissão |
| Auditoria | Auditoria operacional em schemas e handlers legacy; adapter Core de laboratório é logging | Nenhuma alteração aos esquemas | Core AuditSink operacional ainda requer contrato/adaptador de storage aprovado |
| Configuração | Segredo/configuração operacional lidos no bootstrap `auth.py` | Core host mantém configuração Flask separada de configuração namespaced | Secret Provider operacional ainda não está ligado; nenhum segredo foi movido |

## Contratos utilizados

- `CoreServices`, `Identity`, `SessionLifecycleService`, `OAuthProvider` e `CoreOAuthFlow`.
- `HostSessionLifecycle` exige writer da identidade canónica do host; não cria esquema de sessão.
- `AuthlibGoogleProvider(remote)` adapta os métodos já existentes do Authlib e retorna userinfo ao `CoreOAuthFlow`, que valida issuer, nonce, email verificado e subject antes da resolução de identidade. O host expõe a instância como `google_provider`, sem alterar o objeto `google` usado pelas rotas antigas.
- Instanciar o adapter não troca código, não lê credenciais e não contacta Google. A configuração continua explícita no host.

## Dependências eliminadas

- A implementação do ciclo de transição de sessão deixou de estar duplicada no `LegacySessionLifecycle`; o lifecycle de host é uma implementação Core reutilizável.
- A configuração/métodos remotos Authlib deixam de exigir acoplamento da camada OAuth Core à composição Flask; provider é injetado.

## Dependências restantes / limites

- `auth.py` continua responsável pelas rotas operacionais de login/callback e pelo registo Authlib, como exigido para preservar o fluxo legacy.
- `clients.py` continua autoridade para binding, sessão, autorização, membership, seleção de conta, delegação e revogação. `support.py` continua autoridade de permissões e notificações. `hosting.py` ainda depende de consultas `clients.py` e inicialização pela composição legacy.
- A autorização não foi extraída para queries próprias para evitar duplicar regras ou enfraquecer revalidação/revogação.
- Nenhuma credencial real, Google ou serviço operacional foi usado. OAuth Google não é declarado operacional no Core.

## Testes

Ver `G44-F-TESTS.md` para comandos e resultados. Apenas fixtures locais/sintéticas.
