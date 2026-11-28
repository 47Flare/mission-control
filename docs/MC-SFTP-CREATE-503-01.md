# MC-SFTP-CREATE-503-01 — Diagnóstico do 503 de criação

## Estado inicial

Em 2026-11-28, a rota do SFTP Manager devolveu o erro genérico `sftp_manager_unavailable` (503). Os serviços `47flare-sftp-synthetic-a-agent` e `47flare-sftp-synthetic-a-sshd` estavam ativos no CT 47001. A consulta limitada ao journal do agente entre 02:15 e 02:30 UTC não encontrou entradas. O handler do plugin convertia exceções inesperadas em 503 sem as registar; os logs existentes não identificavam a etapa.

O estado observado do Core DEV após esse pedido foi a release `atlas-mc-logs-01-e5a2697`, Core e worker ativos, health 200, SFTP Manager 0.3.0 aplicado. A instabilidade transitória vista numa listagem de serviços foi seguida por arranque dos dois serviços às 02:30:14 UTC; não foi encontrada uma entrada de erro do Core associada ao pedido nesse intervalo. Esta observação, por si só, não prova que o reinício causou o 503.

## Instrumentação 0.3.1

Foi acrescentado diagnóstico limitado ao fluxo de criação. O log inclui somente uma etiqueta de etapa, o nome da classe de exceção e um código estável validado/allowlist. Não inclui mensagem livre da exceção, chave pública, chave privada, IDs de conta/alojamento/acesso, operação, nem conteúdo do pedido.

Etapas registadas: revalidação de autorização, leitura de entitlement, pré-validação do agente, associação de serviço, validação de entrada, reserva/completação no repositório, auditoria, chamada/resposta do agente e publicação no Resource Registry. Erros esperados de validação não são registados como falhas inesperadas.

Esta versão serve para identificar a causa do pedido real; não declara o E2E concluído nem substitui a correção da causa quando comprovada.

## Validação local

- `tests/test_sftp_manager.py`: 48 aprovados.
- `tests/test_sftp_linux_agent.py`: 13 aprovados, 1 ignorado por exigir Linux real.
- `tests/test_plugin_distributions.py`: 21 aprovados.
- `git diff --check`: aprovado.

## Operação real

Em 2026-11-28 às 02:44:33 UTC, depois de instalar a 0.3.1, foi feito o único novo pedido de criação autorizado no Dashboard. O Core registou apenas:

```text
sftp_create_failed stage=repository_reserve error_type=OperationalError error_code=none
sftp_create_failed stage=manager_create error_type=OperationalError error_code=none
```

A autorização, revalidação, entitlement, resolução do alojamento e pré-validação do agente passaram: o código só chega à reserva SQLite depois dessas etapas. A pré-validação consulta as capacidades do agente. A exceção na reserva ocorre antes de `agent.create_access()`, portanto a chave pública não foi enviada para instalação. O journal do agente não emitiu entradas no intervalo.

### Causa comprovada

A reserva usa `SQLiteAccessRepository.begin_create()`. A versão instalada espera o schema 3 e insere `principal_id` em `sftp_accesses`. Uma consulta SQLite estritamente read-only ao schema do próprio SFTP Manager mostrou `sftp_schema.version=2`; a tabela não tem `principal_id` nem `registry_relation_id`. Assim, a inserção da reserva falha antes de qualquer pedido ao agente. Esta conclusão resulta da instrução SQL e dos nomes/versão do schema; a mensagem SQLite livre não foi registada.

O Core compõe o port SFTP a partir de `demo_module.build_demo6_bundle(...)`; esse adapter fixa o repositório em `/var/lib/47flare-sftp-manager-demo6/access.sqlite3`. Portanto o binding sintético A está a usar o banco de metadados do adapter demo6. A pasta e o ficheiro estão em modos `0700`/`0600`, propriedade `flarecore`, e o filesystem está montado `rw`; não há evidência para atribuir o erro a permissões ou mount read-only.

Não executei `initialize_schema()` nesse banco. Embora seja a migração oficial aditiva para v3, mudaria o schema da base associada a `demo6-dev`, contra a instrução de preservar esse perfil. O contrato host-owned atual também não oferece caminho de repositório por binding. Para prosseguir sem tocar em demo6, falta o Core disponibilizar um armazenamento SFTP isolado para o perfil sintético A (por exemplo, `core.plugin_storage` aprovado ou um caminho dedicado host-owned por binding) e provisioná-lo com schema 3. Não alterei Core nem outros plugins.

O 503 ocorreu antes da reserva concluir; a tabela não recebeu um acesso e o agente não recebeu a chave pública de criação. A chave privada de teste foi removida localmente. Não houve ligação OpenSSH, transferência, isolamento ou revogação, pois não existiu credencial emitida.

## Estado de entrega

- SFTP Manager 0.3.1 ativo/aplicado no Atlas DEV; health 200. Hash da wheel: `cf6ac7c55baa5e847321903851d9db81296d45474cb5bd0a440848e696dbce84`.
- Backup e rollback do executor: `/opt/47flare-core-standalone/backups/plugin-sftp-manager-20261128T024234Z` e `venv-previous` correspondente.
- Agente sintético A no CT 47001 permaneceu ativo; não houve chamada de criação. `demo6-dev`, perfis, alojamentos comerciais e permissões SQL não foram alterados.
- O bloqueio remanescente é exclusivamente armazenamento host-owned por perfil, com schema v3. Após essa capacidade, a validação SFTP real ainda precisa de uma criação pelo Dashboard e das transferências/revogação.
