# Accounting Manager 0.1.0 — pacote para revisão Atlas

## Estado do artefacto

- Wheel: `47flare_accounting_manager-0.1.0-py3-none-any.whl`
- SHA-256: `f828401ab0fdc042bde57843b53283a9dcafc121b00ef98f39ee5c8a72302d82`
- Manifesto: `accounting-manager`, API Core `1.1.0`, quatro permissões ativas no pacote.
- Dependência de runtime: Flask `>=2.2,<4`; Python `>=3.11`.
- Áreas incluídas: Overview, Revenue, Expenses, Customers, Suppliers, Recurring, Payments, Reports, Settings e Audit.

## Evidência local

- 26 testes de unidade/integração passaram com `unittest discover -s tests/accounting_manager -v`.
- Cobertura exercitada: precisão de valores, isolamento tenant/scope, concorrência e idempotência, transações e chaves estrangeiras, correções compensatórias, pagamentos parciais, recorrência/forecast, filtros, permissões Core, CSRF, CSV, settings/categorias editáveis e estado vazio sem criação automática de base.
- Wheel construída com `pip wheel --no-deps --no-build-isolation` e importada depois de instalação em diretório temporário isolado; manifesto 0.1.0 carregado com sucesso.
- Não foram utilizados dados de clientes, contas, credenciais ou serviços reais.

## Revisão e instalação pedidas

Ao responsável pelo Atlas: rever o contrato, o manifesto e o wheel; confirmar o hash e a proveniência da build; indicar o processo host-owned para aprovação de permissões, storage privado e composição no Mission Control DEV. Após aprovação, instalar apenas numa composição DEV sintética, executar os cenários do pedido consolidado em `ATLAS-HOST-REQUEST.md` e devolver evidência da shell, autorização e persistência antes de qualquer ativação mais ampla.

O wheel não está aprovado nem instalado. A aprovação e composição host-owned continuam em falta. A integração de Service Entitlements runtime, storage/migrations gerido pelo host, AuditSink/event outbox e operações install/update/disable continuam dependências do Atlas.

## Limites funcionais desta versão

- Trata-se de gestão financeira operacional. Não é contabilidade estatutária/fiscal, não emite faturas certificadas e não calcula impostos.
- Registos e categorias começam vazios, salvo categorias iniciais editáveis criadas por ação autorizada. Não há dados fictícios apresentados como reais.
- Pagamentos são lançamentos manuais no livro e permitem alocação parcial; não movimentam fundos nem integram bancos/gateways.
- Recorrência alimenta previsões/materialização manual; não agenda cobranças automáticas.
- Custos por cliente/serviço/recurso dependem de associação manual. Não há ingestão de métricas nem reconciliação automática de custos partilhados.
- Auditoria atual é local ao plugin e pseudonimiza o ator; não substitui o `AuditSink`/outbox do host.
- O artefacto fornece uma rota de plugin compatível com os contratos locais Core API 1.1, mas não pode montar-se no Dashboard DEV sem aprovação e nova composição do Atlas.
