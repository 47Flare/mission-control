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

Pendente de publicação controlada 0.3.1, recolha do diagnóstico sanitizado do único pedido de criação e correção estrita da causa observada. Manter os testes limitados ao alojamento sintético A na porta 2223. Não tocar em `demo6-dev`, alojamentos comerciais ou permissões SQL.
