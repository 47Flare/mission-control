# MC-CORE-PERMISSIONS-UX-01

## Implementação

`/dashboard/admin/core/permissions` passa a ser um percurso dedicado e account-first:

1. Lista de contas com pesquisa, estado e classificação.
2. Utilizadores associados e papel da associação.
3. Capacidades publicadas pelos plugins ativos, agrupadas por módulo.
4. Ligações para a Central de Logs e Auditoria filtrada pela conta.

A página usa a identidade Superadmin, a sessão, a autorização `admin:core`, o CSRF e as operações de grant/revoke já existentes. Não cria sessões, papéis nem uma camada de autorização paralela. A ficha de conta continua a gerir utilizadores e associações; a Central de Logs e Auditoria continua a ser a única interface de histórico.

## Estado efetivo

O Core continua a ser a autoridade. O ecrã consulta `AdministrationStore.has_permission` e mostra separadamente grant explícito, entitlement de pacote, override de negação e estado do serviço. O papel `manager` não herda capacidades de módulos no modelo atual e a interface diz isso explicitamente. A autorização por recurso continua a ser verificada pelo backend em cada pedido; o estado mostrado é a projeção account-level e não promete acesso a um recurso individual.

Quando uma conta tem registos de pacotes atribuídos, `permission_grant` recusa gravar capacidades que não estejam num entitlement da versão de pacote ativa. Sem registos de pacote, preserva-se o comportamento legado. As mesmas verificações são usadas pelos fluxos Core que chamam `AdministrationStore.mutate`, não apenas pelos formulários HTML.

## Classificação de conta

Foi criada a tabela aditiva `core_account_classifications`, com valores `client` ou `laboratory`, autor e timestamp. A ausência de registo aparece como “Por classificar”. A classificação é manual, auditada em `core_admin_audit` como `account.classification_changed` e não altera `core_accounts.is_test`, grants, billing, serviços ou autorização.

### Migração corretiva

A primeira publicação manteve o marcador de esquema em v8. Em instâncias já na v8, `migrate_supported_schema()` considerava a base atualizada e não executava `initialize_schema()`, deixando a nova tabela ausente. O `snapshot()` da administração falhava então ao executar o `LEFT JOIN` da classificação e a rota apresentava 503 genérico. A correção eleva o esquema para v9 e aceita migração aditiva de v7 ou v8; a criação da tabela continua idempotente e não altera classificações existentes. O teste de arranque parte de uma base v8 sem a tabela, confirma a migração para v9 e executa `snapshot()` com sucesso.

Release corretiva: `atlas-mc-permissions-ux-01-2cfbf1a`. A alteração de runtime limita-se à migração em `core/administration.py`.

## Administração avançada

Overrides continuam disponíveis em `/dashboard/admin/core/advanced`, destinados a operações técnicas. A página normal de Permissões não mostra os formulários de override nem inventário de servidores. Os destinos existentes de contas, utilizadores, servidores e logs são preservados.

## Limites da apresentação

- A lista de serviços reflete associações e estados persistidos no Core; não infere provisionamento remoto.
- Grants ao nível da conta não demonstram acesso a cada recurso. O plugin/host volta a validar conta, serviço, recurso, operação e revogação.
- Eventos históricos são consultados na Central de Logs e Auditoria. A interface não fabrica eventos nem aumenta a instrumentação de leituras.
- A pesquisa e os filtros da lista funcionam no browser sobre os dados autorizados já fornecidos pelo Core.

## Testes

- `tests.test_core_administration`
- `tests.test_core2_phase_b`
- `tests.test_audit_center`
- `tests.test_dashboard_shell_optional_plugin`

Os testes cobrem classificação explícita e auditada, ausência de efeito na autorização, grants reais, teto de pacote, listagem e navegação, CSRF via sessão de teste, isolamento A/B, recusa de identificador cruzado, idioma e presença do Dashboard Shell.
