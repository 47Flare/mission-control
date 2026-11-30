# Accounting Manager — arquitetura inicial

Estado: proposta de arquitetura e serviço operacional sintético local (movimentos, alocações, consultas e projeções); ainda não é um plugin registado nem instalável no Plugin Manager. Ver `ATLAS-HOST-REQUEST.md` e `plugins/accounting_manager/README.md`.

## Limites de responsabilidade

O Core permanece autoridade para identidades, contas Atlas, memberships/delegações, políticas de autorização, packages/entitlements concedidos e resolução dos recursos. O Accounting Manager é dono do ciclo comercial e financeiro: catálogo de preços versionado, compromissos e subscrições, cobranças, documentos internos, pagamentos, créditos, despesas, fornecedores, reconciliação, relatórios, integrações e o respetivo ledger/auditoria de domínio.

O motor comercial vive no plugin. Não há evidência de um contrato Core aprovado para preços, ciclos de cobrança ou subscrições; estes conceitos não devem ser introduzidos no Core só para suportar este produto. O plugin consulta os entitlements do host quando precisa de decidir acesso a capacidades. Um entitlement é uma concessão de serviço, não uma autorização de utilizador: ambas as decisões têm de ser verdadeiras.

Dependências permitidas: contratos públicos `core.contracts`/Plugin Manager e portas opcionais injetadas pelo host. Não importar handlers, stores ou bases de dados de outros plugins. Integrações com Resource Registry e Notifications são adapters sobre contratos host-owned; se a porta não existir, a funcionalidade fica indisponível sem bloquear o Core.

## Dois âmbitos financeiros sem cruzamento

Cada agregado financeiro tem `tenant_account_id` (a conta Atlas que possui os dados) e `ledger_scope`:

- `platform_customer`: relação comercial 47Flare → conta cliente. Só o operador autorizado da plataforma gere receitas, custos, margens e cobranças da 47Flare; o cliente recebe uma projeção filtrada dos seus documentos, pagamentos e saldos.
- `tenant_books`: contabilidade própria da conta Atlas. Clientes, fornecedores, receitas, despesas e documentos pertencem à própria conta e requerem permissões `accounting:*` concedidas pelo host, além do entitlement do produto.

As duas dimensões são obrigatórias em todas as chaves, consultas, eventos, documentos e auditorias. Não se infere um âmbito a partir do papel do utilizador nem de um ID enviado pelo browser. Rotas resolvem contexto através da identidade/contexto host e rejeitam referências cujo tenant/scope não coincide. Sem uma chave composta que inclua tenant e scope, a operação é inválida.

Custos internos da plataforma e margens nunca entram no read model do portal cliente. Os custos de recursos partilhados são registados uma vez como custo real; alocações são lançamentos derivados identificados por regra/versão e não novas despesas. A soma das alocações não pode exceder o custo base, salvo ajuste explícito auditado.

## Modelo de domínio proposto

- `AccountingTenant(tenant_account_id, ledger_scope, base_currency, jurisdiction, status)` — fronteira de partição.
- `Party(id, kind, identity_ref?, display_snapshot, billing_snapshot, status)` — terceiros do tenant; a identidade Atlas é apenas uma referência opaca, os dados comerciais são snapshot local versionado.
- `PriceBook` e `PriceVersion` — moeda, montante em minor units, período, vigência e referência opcional a package/service. Nova versão para alterações; nunca atualizar compromissos/documentos antigos.
- `CommercialAgreement` / `Subscription` — tenant/scope, parte, linhas e preços congelados, cadência, estados e datas de renovação. Sem execução de cobrança nesta primeira fatia.
- `FinancialDocument` / `DocumentLine` — tipo (`internal`, `proforma`, `external_fiscal_reference`), sequência e estado próprios, snapshots imutáveis, totais, moeda e origem. Documento fiscal definitivo só por provider certificado validado.
- `Payment` / `PaymentAllocation` — referência externa opaca, idempotency key única por provider+tenant+operação, montante em minor units e alocação transacional. Sem gateway ligado inicialmente.
- `JournalEntry` / `JournalLine` — registo append-only, débito=crédito por moeda e scope. Corrigir com reversão/compensação ligada ao original; não editar ou apagar movimento contabilizado.
- `Expense`, `Supplier`, `ResourceCost`, `CostAllocationRule`, `CostAllocation` — custo real uma vez, recurso opaco resolvido pelo host, critério versionado e distribuição reproduzível.
- `AuditRecord`, `OutboxEvent`, `IdempotencyRecord` — actor/contexto, ação, refs opacas, hash/versão do payload não secreto, chave de repetição e entrega transacional.

Valores são inteiros de unidades mínimas mais código de moeda; nunca `float`. EUR é default, não uma suposição embutida nos registos. A precisão/escala da moeda é provider explícito por código; taxas de câmbio exigem fonte, timestamp e política de arredondamento, e não são inferidas.

## Persistência e integridade

O plugin deve possuir storage isolado e versionado, com constraints compostas `(tenant_account_id, ledger_scope, id)` e foreign keys que carreguem o mesmo scope. O adapter SQLite local tem versões de schema e cria o storage apenas quando `AccountingStore` é chamado explicitamente; está limitado a dados sintéticos. Não constitui ainda o protocolo de migration/upgrade do host e não deve ser apontado a dados de outras aplicações. A escolha de storage durável multi-processo e o contrato de migrations pertencem à integração Atlas. Nenhuma migration foi executada contra dados existentes.

Operações contabilizadas, pagamentos e documentos publicados são append-only. Transação única inclui ledger, idempotência, auditoria de domínio e outbox. Webhooks validam assinatura no adapter, persistem o identificador do evento e respondem repetição de forma idempotente. Reembolso/estorno cria movimento compensatório. Desativar plugin bloqueia novas operações mas mantém leitura/exportação autorizada; desinstalação não apaga dados.

Eventos propostos (nomes sujeitos ao catálogo aprovado pelo host): `accounting.invoice.created`, `.due`, `.overdue`, `accounting.payment.received`, `.failed`, `accounting.subscription.renewal_due`, `accounting.expense.recorded`. Payloads levam refs opacas, tenant/scope e versão; não incluem dados fiscais ou pessoais desnecessários. A outbox não publica sem publisher explicitamente injetado.

## Interfaces de integração

| Capacidade | Direção | Uso e condição |
|---|---|---|
| Core Accounts / Identity / Authorization | Core → plugin | Identidade e contexto autenticados; autorização backend por operação. O plugin nunca cria contas/memberships. |
| Packages / Service Entitlements | Core → plugin | Consulta de serviço concedido e ativo. Não substitui permissão de pessoa nem contém preço. |
| Resource Registry | Core → plugin | Resolver referência de recurso e owner; custos só são ligados após prova de ownership/visibilidade. |
| Notifications / EventPublisher | plugin → Core | Outbox com idempotência e preferência/entitlement; portas opcionais. |
| Servers, Domains, Maily, SQL, SFTP, Ticker | plugin → contrato público | Apenas refs/medição aprovada; sem acesso a DB ou handlers alheios. Integração específica fica para fases futuras. |
| Faturação certificada / pagamentos / bancos / SAF-T / AT | plugin → provider externo | Interfaces tipadas e credenciais via SecretProvider; primeiro só providers sandbox/fakes. Sem emissão fiscal nem movimentos reais nesta fase. |

## Matriz inicial de permissões e entitlements

Permissões propostas (`accounting:*`; confirmar formato/policy do host ao integrar):

| Permissão | Papel funcional proposto | Scope |
|---|---|---|
| `accounting:read` | consulta geral autorizada | tenant/scope atual |
| `accounting:manage` | configurações, terceiros, preços e regras | tenant/scope atual |
| `accounting:billing_read` | documentos e saldo cobrados pela 47Flare | apenas `platform_customer` do próprio tenant |
| `accounting:billing_update` | dados de faturação desse cliente | apenas dados editáveis do próprio tenant |
| `accounting:documents_manage` | documentos internos/proformas | tenant/scope atual |
| `accounting:payments_manage` | registo/importação/reconciliação | tenant/scope atual; confirmar ações sensíveis |
| `accounting:expenses_manage` | despesas, fornecedores e custos | tenant/scope atual |
| `accounting:reports_read` | relatórios do livro autorizado | tenant/scope atual |
| `accounting:integrations_manage` | configurar provider | tenant/scope atual; segredos não regressam ao UI |
| `accounting:audit_read` | auditoria financeira | tenant/scope atual |

O Superadmin da plataforma tem de passar autorização Core para `platform_customer`; acesso a `tenant_books` como operador deve ser um grant distinto e auditado, não herança automática. `accounting_manager` é o entitlement futuro para `tenant_books`; a faturação de serviços 47Flare usa um serviço separado (`platform_billing`) e não concede acesso aos livros próprios. Nomes/semântica dos service types exigem aprovação do host. O manifest não concede direitos por si.

## Interface Mission Control e MCP futuro

Áreas previstas: Overview, Revenue, Expenses, Billing, Subscriptions, Payments, Customers, Suppliers, Reports, Integrations, Settings e Audit, com labels PT/EN no catálogo existente e temas/design system partilhados. Menu é projeção de permissões; cada endpoint repete autorização server-side e CSRF nas mutações.

Contratos de operação terão três classes: leitura, simulação (`preview_*`) e mutação. Cobrar, reembolsar, publicar documento ou exportar fiscal exigirá confirmação ligada ao resumo/hash da simulação, chave de idempotência e autorização contextual. MCP futuro reutiliza serviços de domínio e schemas de argumentos/resultados; não haverá servidor MCP dentro do plugin.

## Fases e critérios de avanço

1. **Baseline e contratos (atual):** inventariar API 1.1, Plugin Manager, manifests, entitlements e Resource Registry; fixar limites e lacunas host-owned. Feito documentalmente neste commit; não prova compatibilidade executável de plugin.
2. **Domínio puro:** valores monetários exatos, códigos de moeda, tipos/validações de documentos, estados e erros; sem I/O ou efeitos. Esta worktree inicia somente `Money`.
3. **Ledger sintético:** storage isolado com migrations próprias após decisão do storage; isolamento por tenant+scope, double-entry, idempotência, correções compensatórias, audit/outbox; dados 100% artificiais.
4. **Read-only UI:** overview, livros e documentos internos sintéticos; PT/EN, claro/escuro, guardas de autorização e testes cross-tenant/scope. Sem publicação.
5. **Comercial interno simulado:** price versions, agreements, calendar de vencimentos, geração de proforma e projeções; nunca gateway/AT.
6. **Custos e Resource Registry:** adapter host-owned, custos partilhados e reconciliação de alocações sem duplicar despesa; aprovação do contrato host se faltar port.
7. **Integrações sandbox:** contracts/providers fake, depois sandbox de faturação/pagamento com confirmação/idempotência e revisão de segurança.
8. **Autónomo por tenant:** entitlement próprio, lifecycle install/disable/update/export/restore e isolamento extremo; não declarar produto vendável até auditorias e operação comprovada.
9. **Fiscal e real:** fora do âmbito atual; requer parecer legal, fornecedor certificado compatível, validação de retenção/exportação, aprovação e plano operacional específico.

## Riscos e questões host-owned

- A base `feature/atlas-core2-consolidation` usa Core API 1.1.0, mas não apresenta ainda em `CoreServices` uma port tipada de Package/Entitlement; a assinatura `ServiceEntitlementResolver` e suporte de manifesto não provam que a composição ativa forneça consulta autorizada.
- O Resource Registry é uma extensão opcional em alguns contratos/branches; confirmar a composição host aprovada e a semântica de ownership antes de associação de custos.
- O checkout tem apenas uma implementação de plugin de exemplo; falta provar o ciclo Manager/Distribution para este plugin e aprovar o manifesto no host.
- Não há contrato comum documentado para storage/migrations isolados de plugins, nem garantia operacional de transações concorrentes no SQLite local.
- Jurisdição PT, retenção documental, privacy-by-design, numeração, certificação, SAF-T/AT e obrigações de pagamento precisam de revisão profissional atualizada antes de qualquer documento fiscal definitivo.
- Relatórios MRR/ARR/churn dependem de definição explícita de receita recorrente, estados, cancelamento, créditos, impostos e FX; não apresentar até as métricas terem semântica escrita e fixtures verificáveis.
- Perda de outbox, chave duplicada, mudança de membership, desativação, reativação e transferência de tenant são fronteiras de integridade/teste obrigatórias.

## Requisitos a apresentar ao responsável pelo Core/Atlas

1. Port read-only tipada para consultar Service Entitlements ativos por identidade/contexto e serviço, sem dar ao plugin autoridade para os criar.
2. Contrato de Resource Registry estável com resolver host-owned (tipo, owner account, estado e contexto autorizado), sem import de store.
3. Naming/semântica aprovados para `platform_billing` vs `accounting_manager`, separando entitlement comercial da plataforma dos livros autónomos.
4. Permissões `accounting:*` aceites no guard do host e lifecycle de grants (revogar no deactivate/uninstall, restaurar só por política explícita).
5. Contratos host-owned para eventos/outbox/notifications e confirmação MCP/action sensível, se disponibilizados.
6. Política de storage, migrations e exportação/retention para dados que têm de sobreviver à desinstalação do plugin.
