# Accounting Manager 0.1.5 — aprovação host-owned

Este pedido destina-se à revisão do Atlas para integração no Mission Control DEV. Não autoriza instalação, ativação, envio de notificações ou uso de dados financeiros reais.

## Capacidades já consumidas pelo plugin

Manter os contratos existentes e as aprovações independentes por service key:

| Capacidade | Uso requerido |
| --- | --- |
| `core.plugin_storage` | Storage privado do plugin; aplicar migrations sequenciais 1–9 por `migrate()` explícito no lifecycle. |
| `core.account_context` | Contexto de conta de cliente revalidado para cada pedido Superadmin. |
| `core.platform_context` | Contexto host-owned da conta interna 47Flare, sem membership, ligado ao service key aprovado para esse uso. |
| `core.service_entitlements` | Consultar limites numéricos de cada serviço e operação aplicável; não tratar limites como autorização booleana. |
| `core.resource_authorization` | Grant/revalidate por pedido, vinculado à conta, serviço, sessão, operação e recurso `financial-ledger`. |
| `core.events` | `publish_from_worker` para a outbox do domínio e, após aprovação, notificações. Stores do plugin e Core permanecem transacionalmente independentes. |
| `context.services.audit` | Evento host `financial_operation` com metadata allowlisted (`operation`, service key e ledger scope); detalhe contabilístico continua na auditoria local do plugin. A chamada é fail-closed. |
| `context.resources.resolve_service_id` | Revalidar associação ativa da conta para o service key selecionado. |
| `context.resources.discover` | Localizar exatamente um recurso ativo `financial-ledger`, com provider `accounting-manager`, service ID resolvido e metadata `ledger_scope`; scope de leitura `resource_read_types=("financial-ledger",)` tem de ser aprovado pela composição confiável. |
| CSRF e autorização de rotas do Core | Guardas host-owned em todas as mutações e exportações. |

Service keys: `accounting-manager.tenant-books` e `accounting-manager.platform-billing`.

Resource type: `financial-ledger` v1.0.0, metadata `ledger_scope`.

## Policies, operações e permissões

Solicita-se allowlist de policies independentes para cada service key acima; não aprovar wildcard, fallback ou reutilização de grant entre serviços. O plugin declara e utiliza estas permissões:

| Operações | Permissão |
| --- | --- |
| Consultar páginas, movimentos, contexto e overview | `accounting:read` |
| Provisionar explicitamente livro, inicializar storage, criar/corrigir movimentos, gerir partes/categorias/definições/recorrências e políticas de lembrete | `accounting:manage` |
| Registar pagamentos, confirmar/rejeitar reporte de pagamento e colocar aviso manual na outbox local | `accounting:payments_manage` |
| Reportar pagamento como cliente | `accounting:payment_report` |
| Exportar relatório CSV | `accounting:reports_read` |

Para cada pedido Superadmin, a policy de Resource Authorization deve restringir resource type `financial-ledger`, operação resultante da permissão (`accounting.read`, `accounting.manage`, `accounting.payments_manage`, `accounting.payment_report`, `accounting.reports_read`) e service key exata. Mutações ficam protegidas ainda pelo guard de rota, CSRF, associação e entitlement. A vista cliente de `platform_customer` só recebe a projeção de faturação; não aprovar acesso a custos, fornecedores, margem ou rentabilidade interna.

O provisioning Registry ocorre apenas no POST explícito Superadmin `/dashboard/accounting/provision`, após validação de conta, autorização, associação e entitlement. GET não regista recursos. A descoberta Core é active-only e não prova ausência de uma incarnation revogada histórica; reconciliação de recursos revogados permanece host-owned e o plugin falha fechado.

## Worker, eventos e notificações

O plugin declara a tarefa periódica existente `deliver-domain-events` (intervalo 60 s, timeout 30 s). Solicita-se a composição normal do `plugin_worker` que carrega a distribuição aprovada e invoca o entry point/tarefa com lifecycle e isolamento de plugin; não se solicita scheduler novo no Core. A execução drena eventos financeiros locais e avisos pendentes. Requer testes host-owned de retry e idempotência da chave de enqueue; não se alega exactly-once.

Eventos financeiros existentes: `accounting-manager.revenue.recorded`, `accounting-manager.expense.recorded` e `accounting-manager.payment.received`. São publicados pelo worker para o mesmo `account_id`, `service_id` e permissão capturados e revalidados para a outbox. Os payloads são sanitizados e não contêm detalhes financeiros ou PII. A auditoria local registra operações detalhadas (movimento, correção compensatória, payment/report, recorrência, aviso e configurações) na mesma transação do domínio quando aplicável; a auditoria Core recebe apenas a categoria/resultado e o nome da operação, sem montantes, nomes de cliente, descrições ou referências de pagamento.

Novos eventos de notificação para aprovação explícita:

| Event ID | Service key | Permissão Core para resolver destinatários |
| --- | --- | --- |
| `accounting-manager.books.customer-notice` | `accounting-manager.tenant-books` | `accounting:read` |
| `accounting-manager.books.admin-alert` | `accounting-manager.tenant-books` | `accounting:payments_manage` |
| `accounting-manager.billing.customer-notice` | `accounting-manager.platform-billing` | `accounting:read` |
| `accounting-manager.billing.admin-alert` | `accounting-manager.platform-billing` | `accounting:payments_manage` |

O manifesto declara `in_app,email`, títulos PT/EN, campos escalares `message`, `due_date`, `days_delta`, supressão via `notifications_suppressed` e recurso via `resource_id`. O texto configurável é limitado a 240 caracteres. O plugin nunca envia email nem aceita endereços de destinatário; o Core resolve membros elegíveis, Superadmins, consentimento e canais. Solicita-se confirmação host-owned de que a resolução de `admin-alert` corresponde aos Superadmins ativos com a permissão indicada e preferências aplicáveis. Email continua sujeito aos controlos globais e ao consentimento individual Core.

**Limite de cancelamento:** o plugin cancela e revalida avisos enquanto estão na sua outbox. Imediatamente antes do enqueue verifica binding ativo, service key/ID, expiração e saldo pendente. Depois de o Core aceitar um evento, a API atual não oferece cancelamento nem revalidação da cobrança/due date antes da entrega final. Solicita-se uma capacidade Core de elegibilidade/supressão no processamento da notificação (incluindo settling, alteração de vencimento e revogação) ou indicação de contrato já existente que garanta esse comportamento. Até lá não se pode garantir cancelamento pós-enqueue; a ativação dos quatro eventos deve permanecer condicionada à aprovação explícita desta limitação.

## Dependências adicionais em falta

1. **Vista central de cobranças:** aprovar a porta existente `core.account_directory` (`list_active`, Superadmin com `admin:accounts:view`, com auditoria), incluindo scope/limite de listagem e padrão de autorização por conta/recurso. O plugin terá de revalidar individualmente `account_context`, service, entitlement e Resource Authorization; a listagem de contas não concede acesso financeiro. Sem esta aprovação, a vista atual opera num livro/conta selecionado e não representa uma fila global de cobranças.
2. **Catálogo e associações de serviços/pacotes:** indicar API Core read-only existente para listar produtos/planos e serviços ativos de uma conta, com os IDs canónicos. `discover_services` só deriva serviços de recursos visíveis e não é um catálogo geral; `own_services` lista serviços do provider. O plugin não criará catálogo paralelo. Até existir aprovação, o filtro de serviço usa uma referência textual operacional e não promete seleção dinâmica de catálogo.
3. **Documentos de cobrança:** indicar store/port Core existente ou aprovar API de upload/download de referências de documento vinculadas à conta, ledger/recurso e permissão. Não foi identificado um contrato geral de anexos adequado; o File Manager de alojamento não é substituto. Até aprovação, apenas é guardado texto de referência externa, sem upload nem acesso a ficheiros.
4. **Supressão final das notificações:** disponibilizar a elegibilidade/cancelamento descrita acima ou confirmar mecanismo existente. Sem isso, alterações/settlement ocorridos após enqueue podem deixar aviso já aceite no pipeline Core.

## Interface Mission Control

As páginas Accounting estendem `client_base.html` e usam o shell, Dock, tema e idioma request-local do Core; não solicitam novas rotas de shell ou mudanças no Core. A navegação mantém a entrada existente. A experiência atual inclui Overview operacional, receitas/despesas, clientes/fornecedores, recorrências, pagamentos, relatórios CSV, definições e auditoria. As vistas de cobrança do cliente continuam separadas da contabilidade autónoma e da finança interna 47Flare.

## Verificação solicitada ao Atlas

- Confirmar parser oficial do manifesto 0.1.5, compatibilidade de navegação/entry point e migrations 1–9 em `core.plugin_storage`.
- Confirmar policies por service key, operações, permissões e scope de leitura `financial-ledger` através do `PluginDistributionSpec`/composition root confiável.
- Confirmar que `deliver-domain-events` é carregada pela composição de worker existente e que as quatro novas notification events estão explicitamente aprovadas, ou rejeitadas, sem envio de mensagens reais durante o teste.
- Confirmar as portas host-owned disponíveis para account directory, catálogo/associações e documentos, ou responder com os contratos/caminhos oficiais.
- Confirmar como o Core garante cancelamento/supressão após evento aceite; se não existir, manter a limitação visível e os canais em estado não ativado até decisão host-owned.

Este documento é um pedido de revisão de capacidades. Não concede grants, policies, serviços, scopes, tarefa ou notificação por si próprio.
