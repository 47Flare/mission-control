# G8.3-B — Gateway simulado em laboratório

## Implementação

`tests/ticker_gateway_lab.py` e `tests/test_ticker_gateway_lab.py` implementam um modelo executável do fluxo, sem integrar o gateway no runtime Flask. O modelo exige `SyntheticDatabase` criado por `ticker_gateway_lab_migrations`, recebe apenas mensagens `SyntheticMail` artificiais e usa `FakeSMTP`. A recolha e o dispatch são desativados por omissão; a opção de ativação existe apenas nesta classe de testes.

O simulador extrai por AST o DDL de inicialização atual de `clients.py` e `support.py` e compila somente a função pura `support._permission_in_db`. Não importa Flask nem altera esses módulos. As migrations v1–v10 correm apenas na base que a fábrica sintética controla.

## Contratos exercitados

- A autorização é uma dependência explícita `AuthorizationAdapter`, injetada na construção do simulador. O gateway não emite identidades: foram removidas `attest_identity()`, `synthetic_client_context()` e `synthetic_superadmin_context()`. Sem adaptador, respostas e operações administrativas falham fechadas; mensagens recebidas sem resolução autenticada ficam em triagem. O adaptador Core deve fornecer identidade autenticada e validar conta, ticket, estado, permissões, delegação e revogação atual. Respostas revalidam `_permission_in_db` dentro da transação de escrita. `From`, `Authentication-Results`, `Message-ID` e assunto não autorizam identidade.
- Mensagens sem identidade resolvida, ambiguidades, respostas automáticas, referências contraditórias, tickets encerrados e tickets de outra conta ficam na triagem. A associação manual exige decisão Superadmin autorizada pelo adaptador, ticket aberto e conta proprietária coincidente. A decisão, mensagem, metadados, evento, estado de origem e auditoria são gravados numa transação.
- A chave de ingestão é SHA-256 de mailbox + UIDVALIDITY + UID. O Message-ID fica como metadado reutilizável. A mensagem e o cursor são gravados na mesma transação individual; falha antes do commit mantém o UID por recolher. Troca de mailbox ou UIDVALIDITY forma outra origem.
- A resposta web é commitada com evento e notificação antes de tentar criar outbox. Erro de enqueue é registado separadamente, sem reverter a resposta. Com gateway desativado, nenhuma outbox é criada.
- Desde G10.3, `record_web_reply(ticket_id, body, ...)` não recebe identidade nem flags de autorização do chamador. O adaptador injetado resolve o ator autenticado e a autorização no mesmo handle SQLite bloqueado para escrita. O laboratório usa `FakeCoreAuthorizationAdapter` apenas em fixtures; é uma simulação, não autenticação real. Código arbitrário dentro do mesmo processo de teste pode controlar a fixture e não constitui fronteira de confiança. A futura integração deverá fornecer adaptador do Core; o Flask ainda não está integrado. Respostas de cliente não controlam destinatário nem criam outbox.
- A nota interna vive na tabela própria e não é projetada na leitura sintética do cliente nem é elegível para envio. A outbox aponta a `ticket_messages`; dispatch verifica que o autor é `superadmin`, revalida o destinatário/contacto, revogação e estado do ticket imediatamente antes da reserva.
- A reserva SMTP é transacional. Aceitação, rejeição e incerteza ficam distintas. Timeout antes da submissão é falha; timeout depois de possível aceitação e resultados desconhecidos ficam `uncertain`/`unknown`, sem repetição. Após reinício, reservas deixadas em `claimed` passam a incertas. Reconciliação administrativa é auditada e não cria tentativa nova. Estado `sent` significa apenas aceitação SMTP simulada, nunca entrega final.
- O parser preserva Message-ID, In-Reply-To e References. HTML é reduzido a texto e conteúdo de anexos não é transportado neste simulador.

## Cobertura executável

`test_ticker_gateway_lab.py` contém cenários para: gateway desligado; mensagem nova; duplicado; Message-ID repetido; UID repetido na mesma mailbox; UID igual noutra mailbox; UIDVALIDITY novo; spoofing; identidade/contacto ambíguo; referência a outra conta; referências contraditórias; ticket fechado; interrupção e retoma; triagem com associação/criação/rejeição/arquivo; isolamento e Superadmin; revogação de delegação e destinatário; falha de enqueue sem perda da resposta web; notas internas; todos os resultados Fake SMTP; concorrência; reinício; reconciliação.

Os seis casos históricos de falha segura são executáveis nos testes correspondentes: spoofing continua em triagem; gateway desligado não chama transporte; incerteza não é repetida; dispatch concorrente envia uma vez; reconciliação é apenas administrativa; ingestão/triagem/associação preserva threading e separação por conta.

## Limites

Este é código e autorização simulados apenas para testes. Não fornece endpoints, sessão Superadmin real, scheduler, cliente IMAP, SMTP, garantias entre processos distribuídos, anexos, envio de HTML, prova real de autenticação Stalwart ou validação de entrega. O adaptador falso pode fabricar decisões no processo de testes e não deve ser usado em runtime. Nenhum destes testes autoriza ativação ou integração funcional. O estado legado de `ticket_email_imap_items.outcome` só distingue `triage`, `duplicate` e `vanished`; a associação final está representada em `ticket_email_ingest_sources.state` e na decisão de triagem.

## Comandos de validação

Executar com o Python isolado já disponível, sem instalar dependências:

```powershell
$py = 'C:\Users\Montas\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe'
& $py -m unittest discover -s tests -p 'test_ticker_gateway_lab.py' -v
& $py -m unittest discover -s tests -p 'test_email_gateway_schema.py' -v
```

Ambos os comandos usam exclusivamente SQLite em memória ou ficheiros temporários sob `tests/`.
