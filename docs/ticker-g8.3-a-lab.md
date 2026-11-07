# G8.3-A — Integridade do esquema do Email Gateway (laboratório)

## Âmbito e sequência

As migrations históricas v1–v9 em `tests/fixtures/ticker_gateway/` foram preservadas sem alterações. A fixture `support_email_gateway_v10.sql` acrescenta verificações e estruturas apenas de laboratório; não está ligada à inicialização da aplicação e não deve ser aplicada a bases existentes nesta fase.

A v10 faz preflight das decisões de triagem e da outbox já existentes. Se encontrar uma decisão cujo `owner_client_id` não seja o proprietário atual do ticket, ou uma outbox cuja mensagem, ticket e número público não correspondam, falha dentro da transação e não deixa alterações parciais. Preserva IDs e dados de `ticket_email_messages` e `ticket_email_processed`, mas remove a unicidade de `Message-ID`; esse campo passa a ser pesquisável, não uma chave de identidade ou deduplicação.

`ticket_email_ingest_sources` representa a identidade estável de origem como `(mailbox, uidvalidity, uid)`, com `source_key` também único. O `Message-ID` é opcional e não único. A garantia vale para uma mailbox e uma geração UIDVALIDITY; mensagens repetidas numa recolha são rejeitadas pela chave estável. Recolha IMAP, validação de autenticação do remetente e associação de identidade permanecem fora deste escopo.

## Restrições impostas por SQLite v10

- Decisões `associate/create` devem apontar para ticket cujo `tickets.owner_client_id` corresponde a `ticket_triage_decisions.owner_client_id`.
- A alteração posterior do proprietário de ticket é recusada quando contradiz uma decisão de triagem já registada.
- Cada linha de outbox deve ligar a mensagem ao mesmo ticket através de `ticket_messages.ticket_id` e transportar o número de `ticket_public_numbers` desse ticket.
- Uma origem IMAP só pode apontar a uma entrada de triagem com o mesmo `source_key`, e uma entrada de triagem só pode estar ligada a uma origem.
- Reutilizar um `Message-ID` em mensagens distintas é permitido nas tabelas canónicas de metadados/processamento.
- Migração aborta integralmente perante dados históricos inconsistentes; não tenta corrigir ou apagar registos.

## Runner de laboratório

`tests/ticker_gateway_lab_migrations.py` recebe uma conexão SQLite já aberta, nunca um caminho, exige a tabela `_ticker_synthetic_fixture` com marcador exato e aplica as migrations ordenadas v1–v10. Recusa conexões com transação aberta, não abre rede/serviços e faz rollback de falha no script. É um helper de testes, não um mecanismo operacional de migração.

## Garantias ainda dependentes da aplicação

- SQLite não consegue provar que `owner_client_id` foi autorizado por sessão, proprietário, delegado ou Superadmin. O gateway tem de validar autorização no momento da operação e lidar com revogação concorrente na mesma transação lógica.
- A relação de mensagem é derivada de `ticket_messages.ticket_id`; não existe um segundo `client_id` em mensagem. A outbox reforça a coerência com o ticket, mas a autorização do destinatário e a exclusão de notas internas continuam a exigir lógica de aplicação.
- `source_key` só é estável se o adaptador a construir deterministicamente a partir da identidade de origem validada. `Message-ID`, `From`, SPF/DKIM/DMARC e cabeçalhos recebidos não provam identidade por si.
- A fixture v10 é uma proposta de evolução de esquema. Compatibilidade com a inicialização do Support Center atual, estratégia de adoção em produção e aplicação sob concorrência exigem revisão própria antes de qualquer integração.
- Os casos históricos em `test_gateway_failclosed.py.txt` que chamam `support_gateway`, rotas Flask ou transporte não podem ser executados sem o runtime do gateway, deliberadamente fora desta missão. Os casos de integridade de esquema foram recuperados como testes sintéticos nesta suite.

## Validação local

Executar da worktree Ticker com o runtime Python disponível:

```powershell
python -m unittest discover -s tests -p 'test_email_gateway_schema.py' -v
```

Os testes usam SQLite `:memory:` ou ficheiro temporário dentro da própria pasta de testes. Não consultam serviços, credenciais, bases reais ou outras worktrees.
