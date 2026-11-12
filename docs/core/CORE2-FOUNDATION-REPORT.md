# Core 2.0 — fundação de domínio (fase A, fatia inicial)

Esta entrega acrescenta uma base aditiva ao SQLite standalone existente, sem criar outra aplicação nem alterar o Plugin Manager.

## Modelo introduzido

- Catálogo de pacotes com versões imutáveis e definição JSON validada.
- Atribuição de uma versão concreta de pacote a cada conta.
- Registo de serviços ligados ou por provisionar, sem executar provisionamento externo.
- Entitlements declarativos e overrides de permissão por conta com auditoria.
- O catálogo de pacotes não concede permissões por si. A operação continua dependente de identidade ativa, associação, grant de utilizador e conta ativa. Um override `deny` prevalece sobre qualquer `allow` da conta e a revogação do grant individual continua a prevalecer.

## Migração e segurança

O esquema Core Admin passa de versão 3 para 4 através de DDL aditivo, na mesma transação SQLite usada pela inicialização existente. Não são criados pacotes de demonstração nem associações nos dados atuais. Não há credenciais, dados pessoais ou bases operacionais neste relatório.

O catálogo de plugins continua a usar as distribuições e manifestos aprovados pelo host. Esta fase não aceita uploads, não descobre plugins arbitrários e não ativa código.

## Validação

Executado com SQLite e utilizadores sintéticos:

```text
python -m unittest tests.test_core2_domain_foundation tests.test_standalone_identity_evolution tests.test_standalone_client_journey
Ran 20 tests — OK
```

`compileall` e `git diff --check` também passaram. Os testes de navegador/HTTP real da instância DEV e a publicação CT 47000 ainda não foram efetuados nesta fatia.

## Limites desta fase

O Dashboard ainda não inclui ecrãs/rotas para catálogo de pacotes, associação de pacote, serviço ou override. Também não foram introduzidos editor versionado de pacote, lifecycle de manifests, API OpenAPI, definições de email/settings nem a jornada unificada de criação de cliente. Esses são próximos consumidores da fundação e não devem ser considerados entregues por este relatório.
