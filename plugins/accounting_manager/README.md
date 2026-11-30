# Accounting Manager — serviço operacional local

Este pacote contém factory e manifesto Atlas Core 1.1, interface responsiva PT/EN no Dashboard, e store SQLite opt-in para desenvolvimento sintético. A wheel está preparada para revisão do host; ainda não foi aprovada nem instalada pelo Atlas. O host tem de aprovar explicitamente o artefacto, associar storage/configuração privada, conceder permissões e montar uma nova composição. Não usar para registos financeiros reais.

## Exemplo de uso em laboratório

```python
from datetime import date
from pathlib import Path

from accounting_manager import (
    AccountingService, AccountingStore, FinancialScope, LedgerScope,
    ManagementReports, Money,
)

store = AccountingStore(Path("devdata/accounting-synthetic.sqlite3"))
service = AccountingService(store)
scope = FinancialScope("synthetic-account-1", LedgerScope.PLATFORM_CUSTOMER)
customer = service.add_party(scope, kind="customer", name="Cliente sintético",
                             actor_ref="synthetic-admin")
invoice = service.post_entry(
    scope, kind="revenue", amount=Money.from_major("125.00"),
    effective_date=date(2026, 12, 1), due_date=date(2026, 12, 15),
    description="Serviço sintético", actor_ref="synthetic-admin",
    idempotency_key="synthetic-invoice-2026-12", party_id=customer,
    service_ref="hosting-basic", resource_ref="server-synthetic-01",
)
service.record_payment(
    scope, party_id=customer, amount=Money.from_major("25.00"),
    effective_date=date(2026, 12, 10), actor_ref="synthetic-admin",
    idempotency_key="synthetic-payment-001", allocations={invoice: 2500},
)
report = ManagementReports(service).management_overview(
    scope, as_of=date(2026, 12, 12), forecast_months=6,
)
```

Cada entrada exige uma `FinancialScope` explícita e uma chave idempotente. Uma cobrança é um movimento `revenue` com `due_date`; pagamento entra através de `record_payment` e alocações explícitas. `generate_recurring_occurrences` materializa previsões com chaves determinísticas e não inicia cobranças. `reverse_entry` cria um movimento compensatório ligado ao original, preservando o histórico.

## O que os relatórios significam

- Receita, despesa, margem e saldos refletem apenas movimentos que foram registados no store.
- Rentabilidade por servidor/serviço/cliente não consulta Resource Registry nem medição real. As refs são opacas e os custos têm de ser introduzidos por um operador/adaptador autorizado.
- Forecast usa apenas movimentos com `due_date` dentro do horizonte; não infere renovações não materializadas nem churn/MRR/ARR.
- Relatórios são indicadores de gestão operacional. Não são contas estatutárias, livro fiscal, faturas certificadas, extratos bancários ou aconselhamento fiscal.
- SQLite é o adapter sintético desta fase; backup, diretório host persistente, instalação, migrações em produção e retenção após uninstall aguardam contrato host-owned.
- O histórico append-only permanece no storage do plugin. A integração com `AuditSink` do host e publicação pelo outbox/event publisher scoped continuam pendentes da composição host-owned.

## Validação

Da raiz da worktree, com o runtime Python disponível:

```powershell
$env:PYTHONDONTWRITEBYTECODE='1'
& 'C:\Users\Montas\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe' -m unittest discover -s tests\accounting_manager -p 'test_*.py' -v
```
