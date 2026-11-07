# G8.3-A — Integridade do esquema do Email Gateway (laboratório)

## Âmbito e sequência

As migrations históricas v1–v9 em `tests/fixtures/ticker_gateway/` foram preservadas sem alterações. A fixture `support_email_gateway_v10.sql` acrescenta verificações e estruturas apenas de laboratório; não está ligada à inicialização da aplicação e não deve ser aplicada a bases existentes nesta fase.

A v10 faz preflight das decisões de triagem e da outbox já existentes. Se encontrar uma decisão cujo `owner_client_id` não seja o proprietário atual do ticket, ou uma outbox cuja mensagem, ticket e número público não correspondam, falha dentro da transação e não deixa alterações parciais. Preserva IDs e dados de `ticket_email_messages` e `ticket_email_processed`, mas remove a unicidade de `Message-ID`; esse campo passa a ser pesquisável, não uma chave de identidade ou deduplicação.

`ticket_email_ingest_sources` representa a identidade estável de origem como `(mailbox, uidvalidity, uid)`, com `source_key` também único. O `Message-ID` é opcional e não único. A garantia vale para uma mailbox e uma geração UIDVALIDITY; mensagens repetidas numa recolha são rejeitadas pela chave estável. Recolha IMAP, validação de autenticação do remetente e associação de identidade permanecem fora deste escopo.

## Restrições impostas por SQLite v10

- Decisões `associate/create` devem apontar para ticket cujo `tickets.owner_client_id` corresponde a `ticket_triage_decisions.owner_client_id`.
- A alteração posterior do proprietário é recusada se o ticket tiver decisão de triagem, outbox, mensagem com metadados email ou auditoria do gateway. Sem referências do gateway, a alteração continua permitida.
- A alteração de `ticket_messages.ticket_id` é recusada quando a mensagem já tem metadados email ou está referenciada pela outbox.
- Cada linha de outbox deve ligar a mensagem ao mesmo ticket através de `ticket_messages.ticket_id` e transportar o número de `ticket_public_numbers` desse ticket.
- Alterar ou eliminar um número público já referenciado pela outbox é recusado; a outbox também valida updates dos seus próprios ticket, mensagem e número.
- Uma origem IMAP só pode apontar a uma entrada de triagem com o mesmo `source_key`, e uma entrada de triagem só pode estar ligada a uma origem.
- A identidade `(mailbox, uidvalidity, uid, source_key)` da origem é imutável após o registo.
- Alterar posteriormente a chave de origem da triagem ligada é recusado.
- Reutilizar um `Message-ID` em mensagens distintas é permitido nas tabelas canónicas de metadados/processamento.
- Migração aborta integralmente perante dados históricos inconsistentes; não tenta corrigir ou apagar registos.

## Runner de laboratório

`tests/ticker_gateway_lab_migrations.py` cria e controla a própria ligação SQLite. Aceita apenas o modo em memória ou um ficheiro temporário criado pelo próprio helper sob `tests/`; não aceita uma conexão nem um caminho arbitrário. Liga `PRAGMA foreign_keys`, verifica `foreign_key_check` antes/depois de cada transação e aplica v1–v10 em sequência.

O ledger laboratorial guarda hash SHA-256 do SQL e da assinatura dos objetos de esquema esperados por versão. Em repetição, exige sequência contínua, hashes iguais, objetos presentes e correspondência com `support_schema_versions`. A linha do ledger é inserida dentro da mesma transação da migration e só é considerada aplicada após `COMMIT`. Falhas revertem DDL e ledger da versão; a repetição pode retomar a partir da última versão confirmada. O helper continua a ser apenas um utilitário de testes, não um mecanismo operacional.

## Revisão G8.3-A3

As relações também são protegidas contra updates posteriores: mensagens com metadados email não podem ser movidas para outro ticket; números usados por uma outbox não podem ser alterados/removidos; decisões de triagem e respetivo proprietário mantêm correspondência; um ticket com decisão, outbox, metadados email ou auditoria do gateway não pode ser transferido para outra conta; a identidade IMAP é imutável; e a chave da triagem não pode divergir da origem ligada. Tickets sem referências do gateway continuam transferíveis e campos sem relação à titularidade continuam editáveis. Não foi encontrada operação existente do Support Center que mova mensagens entre tickets; qualquer operação futura desse tipo terá de definir explicitamente a política para mensagens já associadas.

O runner não aceita objetos `sqlite3.Connection` nem caminhos externos. A fábrica cria SQLite partilhada em memória ou um ficheiro temporário numa pasta recém-criada sob `tests/`, mantém a localização/capacidade imutáveis e ativa FKs em cada conexão. Antes e depois de cada migration verifica FKs e o ledger. Isto limita o acesso do helper; não substitui isolamento de processo/OS contra código hostil em execução no mesmo interpretador.

## Revisão G8.3-A5 — transferência de proprietário

O trigger `ticket_owner_change_respects_triage_decisions` impede mudar `tickets.owner_client_id` quando existe decisão de triagem, outbox, metadado de mensagem email ligado via `ticket_messages`, ou auditoria do gateway ligada ao ticket. Tentativas falham sem alterar o proprietário, inclusive dentro de uma transação. Tickets sem essas referências continuam transferíveis. Alterações a assunto/data e a inserção de uma resposta web sintética seguida de outbox coerente continuam permitidas. O teste é ao nível do esquema SQLite; a rota Flask não foi exercitada nesta worktree.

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

Os testes usam SQLite em memória ou ficheiro temporário criado sob a pasta de testes. Não consultam serviços, credenciais, bases reais ou outras worktrees. Não existe integração entre este runner e o inicializador do Support Center; o gateway continua ausente do runtime operacional e não foram introduzidas dependências IMAP/SMTP.
