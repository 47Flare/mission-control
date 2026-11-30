# Accounting Manager — arquitetura e decisões

## Âmbito da primeira versão

Plugin financeiro operacional para responder a receitas/despesas, saldos e cobranças pendentes, rentabilidade por cliente/serviço/recurso, custos, vencimentos e previsões. Não é razão fiscal/estatutário nem emite documentos fiscais. Não liga a bancos, gateways ou recolha automática de infraestrutura.

## Limites com o Core/Atlas

- O plugin usa `PluginSource`, `PluginContext`, `PluginManifest`, permissões por rota e menu namespaced do Core API 1.1. Não altera o Core nem cria grants.
- O manifesto declara apenas `accounting:read`, `accounting:manage`, `accounting:payments_manage` e `accounting:reports_read`, e o service `accounting_manager`. A declaração não é uma concessão nem prova de entitlement ativo.
- A identidade da requisição é fornecida pelo host. O scope financeiro contém conta e ledger (`platform_customer` ou `tenant_books`); IDs recebidos de formulários não autorizam acesso.
- A aprovação do artefacto, consulta runtime de service entitlements, diretório persistente do plugin, execução de migrações, `AuditSink`, event outbox e composição DEV são responsabilidades host-owned por confirmar no pedido consolidado.
- `register`/`initialize` não criam schema nem dados. A primeira base só é criada por ação explícita autorizada no ecrã vazio.

## Modelo e integridade

- Valores são `Decimal` na entrada e unidades menores inteiras no armazenamento; moeda acompanha cada movimento. Conversão cambial não é inferida.
- Cada chave estrangeira e leitura/escrita inclui tenant e âmbito financeiro. SQLite usa transação de escrita e constraints compostas.
- Chaves idempotentes são únicas por scope/operação. Reutilização incompatível falha.
- Correções não editam movimentos publicados: criam movimentos compensatórios ligados ao original; auditoria local regista operação e ator pseudonimizado.
- Pagamentos e alocações são gravados numa única transação, com verificação de moeda, cliente, scope e saldo em aberto.
- Recorrência cria ocorrências previstas com chaves determinísticas e sem cobrança automática.
- Relatórios são gestão operacional por movimento registado; margem e previsão não incluem impostos, FX nem custos externos não lançados.

## Interface e idioma

Uma entrada de menu leva às dez áreas operacionais, com formulários POST protegidos pelo CSRF do Core. O plugin mantém navegação interna na sua rota, sem substituir a shell do Dashboard. PT/EN e datas/valores são formatados na interface. EUR é predefinido; categorias iniciais são editáveis. CSV usa a permissão de relatórios.

## Evolução segura

Qualquer integração de faturação, pagamentos bancários, custos automáticos, recurso registry ou eventos entre plugins exige contratos aprovados pelo Atlas e testes de autorização/isolamento próprios. A fase atual não inclui alteração unilateral ao Core nem operações reais.

Ver também [pedido consolidado ao Atlas](ATLAS-HOST-REQUEST.md) e [pacote/evidências para revisão DEV](DEV-REVIEW.md).
