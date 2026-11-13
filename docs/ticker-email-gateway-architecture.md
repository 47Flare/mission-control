# Email Gateway Ticker — arquitetura e integração laboratorial

## Âmbito e estado

O pacote `ticker_gateway` define uma camada de aplicação independente de implementações internas de Flask/Core e de fornecedor de email. Inclui serviço de domínio para tickets, store SQLite dedicada opt-in, rotas cliente/admin e transportes IMAP/SMTP com credenciais injetadas. Não é ligado ao bootstrap legado; o Core v1 só o regista após ativação explícita. `TickerConfig` desliga plugin, processamento, entrega e workers por omissão; workers ainda não estão implementados e a tentativa de os ativar é recusada. Os testes usam contas, bases e servidores sintéticos.

O plugin declara Core API `1.1.0`, capacidades e navegação PT/EN em `ticker_gateway/manifest.json`, sem dependências de peers. O Core Manager carrega a factory apenas quando o host aprova e ativa `ticker`; a factory devolve `TickerCoreV1Adapter`. O hook `register` usa o `PluginContext` para políticas de rota, identidade, configuração e navegação. As rotas de tickets só são montadas com `CoreServices.plugin_ports['ticker.storage_path']` aprovada e serviços Core presentes. O schema nunca é criado implicitamente no arranque; requer `SQLiteTicketRepository.initialize()` numa operação explícita de preparação de dados do plugin.

O Core v1 exige allowlist `trusted_plugins`; a decisão pertence ao host. No snapshot central consultado (`a1f3992`), `create_core_app` encaminha a allowlist e o protetor CSRF para o Plugin Manager. O Ticker não se adiciona automaticamente à allowlist.

O pacote destina-se a revisão e futura integração; não é uma ativação operacional. As migrations v1–v10 continuam sob `tests/fixtures/ticker_gateway/` e o runner em `tests/ticker_gateway_lab_migrations.py` permanece limitado ao laboratório. A correção de snapshot do ledger G16.2 é mantida.

## Limites e contratos

| Área | Contrato | Responsabilidade |
|---|---|---|
| Receção | `IMAPTransport` | Adapter IMAP/SSL ou STARTTLS configurado por valores injetados; UIDVALIDITY/UID, limites de página, parser e cursor durável. Não está ligado a uma caixa real. |
| Normalização | `parse_email()` | Limites de tamanho, parsing MIME, threading, deteção conservadora de autoresponder e descritores de anexos sem escrita em disco. |
| Identidade/autorização | `CoreTicketAuthorization` | Core autentica identidade, resolve contexto ativo e revalida a capability; Ticker verifica propriedade do recurso antes de ler/escrever. |
| Tickets/histórico | `TicketService` / `SQLiteTicketRepository` | Criação, número, estados, prioridades, respostas, notas internas, eventos, Message-ID/threading e dedupe. A store tem de ser dedicada e explicitamente inicializada. |
| Envio | `SMTPTransport` | SMTP universal com TLS validado, threading, resultados aceites/rejeitados/incertos; só mensagens públicas são elegíveis. Sem retry automático após incerteza. |
| Rotas/UI | Core `PluginContext` + `ticket_routes.py` | Lista/detalhe/criação/resposta do cliente e lista/admin, notas e gestão do Superadmin; CSRF e autorização por política do host. |

A rota de estado aceita apenas GET e não altera dados, pelo que não tem ação sujeita a CSRF. O guard Core v1 aplica CSRF a métodos mutáveis e autorização central por rota. O Ticker não implementa sessão ou CSRF paralelos.

O Ticker não importa `support.py`, `auth.py` nem a SQLite Core. Os grants `ticker:*` têm de ser aprovados/atribuídos no Core; declarar capabilities no manifesto não concede acesso. O runtime atual não cria schema nem configura uma porta de store automaticamente.

## Fluxo de entrada

1. A origem estável é `SHA-256(mailbox, UIDVALIDITY, UID)`. `Message-ID` é metadado de threading, nunca identidade ou chave exclusiva de deduplicação.
2. A mensagem é limitada e normalizada. Cabeçalhos `From` e `Authentication-Results` não provam identidade.
3. Sem identidade autenticada pelo Core, com autoresponder, parsing inválido, correspondência ambígua ou autorização insuficiente, a mensagem fica em triagem.
4. Uma referência pública de ticket é apenas uma pista. A associação exige correspondência de threading e autorização atual para a mesma conta.
5. A criação/associação, mensagem, resultado de origem e auditoria devem partilhar uma transação no adaptador persistente.

## Fluxo de saída e reconciliação

O adapter SMTP só pode receber uma mensagem pública confirmada; notas internas são rejeitadas antes de qualquer chamada externa. A entrega não é ligada automaticamente às rotas web porque ainda falta uma outbox durável. O remetente e o destinatário têm de ser fornecidos por composição autorizada; não são inferidos de texto ou cabeçalhos.

A reserva atómica precede submissão. Aceitação significa apenas que o transporte aceitou a submissão, não que a mensagem foi entregue. Rejeição comprovada fica falhada. Timeout ou exceção após possível submissão fica incerta e não é repetida automaticamente. Reconciliação exige autorização do Core, evidência e auditoria; nunca submete novamente.

## Parsing e anexos

O parser limita mensagem bruta a 4 MiB, texto a 60 mil caracteres, anexos a 16 e cada anexo a 2 MiB. Não grava anexos. Retém nome reduzido, tipo, tamanho e hash; o transporte/persistência de bytes, antivírus, política de retenção e apresentação segura continuam por definir. A redução HTML é sanitização básica para texto, não renderização HTML segura.

## Migrations e recuperação

As migrations v1–v10 são exclusivamente fixtures de esquema sintético. O runner controla as suas ligações, valida sequência, hashes, objetos e FKs. Cada versão e respetiva entrada do ledger são confirmadas na mesma transação. `_validate_ledger()` lê as relações no mesmo snapshot SQLite (G16.2), sem mudar a aplicação das migrations. Não existe mecanismo operacional para aplicar estas migrations a uma base do BO.

O repositório persiste tickets, mensagens, eventos, referências de threading, origens recebidas e cursores numa store dedicada. A store ainda requer preparação explícita e não é criada no lifecycle do plugin. Uma submissão SMTP incerta é registada como evento e nunca repetida automaticamente; a outbox durável e a reconciliação ainda não estão ligadas às rotas.

## Testes e comandos

Executar a suite completa no ambiente G9 da worktree:

```powershell
.\dev\test.ps1
```

O runner usa Python isolado e guardas de laboratório. Testes que requerem Linux Engine são ignorados no Windows. O código novo tem testes unitários sintéticos para ingestão, parsing, duplicados, concorrência, isolamento, rejeição, saída, falha de enqueue, estados incertos e reconciliação.

## Estado e bloqueios

- **Implementado e testado localmente:** domínio de tickets, numeração sequencial, histórico/notas, isolamento por conta, rotas CSRF do host, store SQLite dedicada, parser, cursores IMAP, deduplicação por origem, threading, adapters IMAP/SMTP TLS e tratamento de submissão incerta.
- **Simulado:** autenticação de remetentes, Core authorization, transporte IMAP/SMTP, lifecycle sem plugin e renderização de UI através de host Flask sintético.
- **Bloqueado pelo Atlas:** porta tipada de storage/migrations, schema declarativo de configuração e secrets scoped, resolver de contexto de conta para Superadmin global, grants/capabilities e worker supervisionado.
- **Ainda não implementado:** outbox transacional para respostas/notificações, UI de triagem/reconciliação, política de anexos e retenção.
- **Não validado operacionalmente:** conexão com servidores reais, instalação pelo Plugin Manager Core e operação no Dashboard DEV.

Não ligar os transportes ou preparar a store em produção até existir composição aprovada e teste operacional autorizado.

## Comunicação entre módulos

O gateway usa chamadas tipadas através de ports e uma transação Unit of Work partilhada com o adaptador Support. Não foi introduzido um barramento de eventos: a ingestão precisa de atomicidade entre reserva, associação/criação, mensagem e auditoria; eventos assíncronos exigiriam uma transactional outbox no Core e não trazem benefício demonstrado nesta fase. Nenhum módulo Ticker importa implementações internas de Core, Maily ou Support.

O mapa de dependências e o grafo de imports estão em `ticker-email-gateway-dependencies.md`.
