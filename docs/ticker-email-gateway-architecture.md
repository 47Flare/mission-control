# Email Gateway Ticker — arquitetura e integração laboratorial

## Âmbito e estado

O pacote `ticker_gateway` define uma camada de aplicação independente de implementações internas de Flask/Core e de transportes concretos. `TickerPlugin` inicializa sem adapters e expõe capacidades disponíveis. Não é ligado ao bootstrap legado; o Core v1 pode registá-lo apenas por ativação explícita. Não contém cliente IMAP/SMTP e não arranca workers. `TickerConfig` desliga plugin, processamento, entrega e workers por omissão; workers ainda não estão implementados e a tentativa de os ativar é recusada. Os testes usam armazenamento SQLite sintético e adaptadores falsos.

O plugin declara Core API `1.1.0` e o entrypoint `ticker_gateway:create_plugin` em `ticker_gateway/manifest.json`, com dependências de registry vazias. O Core Manager carrega a factory apenas quando o integrador inclui `ticker` em `enabled_plugins`; a factory devolve `TickerCoreV1Adapter`, que delega no `TickerPlugin`. O hook `register` usa o `PluginContext` do Core para registar a rota administrativa, permissão `ticker:manage` e navegação bilingue; o hook de shutdown é idempotente. Não há registo global nem registry paralelo.

O Core v1 exige allowlist `trusted_plugins`; a decisão pertence ao host. No snapshot central consultado (`a1f3992`), `create_core_app` encaminha a allowlist e o protetor CSRF para o Plugin Manager. O Ticker não se adiciona automaticamente à allowlist.

O pacote destina-se a revisão e futura integração; não é uma ativação operacional. As migrations v1–v10 continuam sob `tests/fixtures/ticker_gateway/` e o runner em `tests/ticker_gateway_lab_migrations.py` permanece limitado ao laboratório. A correção de snapshot do ledger G16.2 é mantida.

## Limites e contratos

| Área | Contrato | Responsabilidade |
|---|---|---|
| Receção | `InboundTransportPort` | Adaptador futuro recolhe páginas; Maily mantém mailbox e credenciais. Não existe implementação IMAP nesta entrega. |
| Normalização | `parse_email()` | Limites de tamanho, parsing MIME, threading, deteção conservadora de autoresponder e descritores de anexos sem escrita em disco. |
| Identidade/autorização | `CoreAuthorizationPort` | Core autentica identidade e verifica permissões, conta, ticket, delegação e revogação dentro do UoW de escrita. Ticker não emite identidades. |
| Tickets/histórico/triagem | `SupportCenterPort` | Adaptador Support usa a transação fornecida; o Support continua dono das regras e projeções de cliente. |
| Persistência/fila/auditoria | `GatewayStorePort` / `GatewayUnitOfWork` | Implementação futura deve garantir reservas e gravações atómicas e duráveis. A implementação de produção não está incluída. |
| Caixa/remetente/envio | `MailServicePort` | Maily fornece identidade de envio canónica e operação de submissão; Ticker não configura caixas nem guarda credenciais. |
| Rotas/UI | Core `PluginContext` + `routes.py`; `TickerAdminInterface` | Rota `/admin/ticker/status` registada apenas no hook Core v1 e protegida por `ticker:manage`. Não há página de triagem nem rotas de cliente. |

A rota de estado aceita apenas GET e não altera dados, pelo que não tem ação sujeita a CSRF. O guard Core v1 aplica CSRF a métodos mutáveis e autorização central por rota. O Ticker não implementa sessão ou CSRF paralelos.

O Core atualmente centraliza as permissões no Support Center (`support._permission_in_db()` e verificações das rotas). O adaptador real deve reutilizar esse contrato, não implementar utilizadores ou permissões paralelas. A integração Flask futura deve receber a identidade autenticada do Core e revalidar autorização no momento da escrita.

## Fluxo de entrada

1. A origem estável é `SHA-256(mailbox, UIDVALIDITY, UID)`. `Message-ID` é metadado de threading, nunca identidade ou chave exclusiva de deduplicação.
2. A mensagem é limitada e normalizada. Cabeçalhos `From` e `Authentication-Results` não provam identidade.
3. Sem identidade autenticada pelo Core, com autoresponder, parsing inválido, correspondência ambígua ou autorização insuficiente, a mensagem fica em triagem.
4. Uma referência pública de ticket é apenas uma pista. A associação exige correspondência de threading e autorização atual para a mesma conta.
5. A criação/associação, mensagem, resultado de origem e auditoria devem partilhar uma transação no adaptador persistente.

## Fluxo de saída e reconciliação

Uma resposta pública já confirmada pelo Support pode ser enfileirada separadamente; falha de enqueue é auditada sem desfazer a resposta web. Notas internas não são elegíveis. Antes da reserva, Core volta a validar o destinatário e a autorização; Maily fornece o remetente canónico.

A reserva atómica precede submissão. Aceitação significa apenas que o transporte aceitou a submissão, não que a mensagem foi entregue. Rejeição comprovada fica falhada. Timeout ou exceção após possível submissão fica incerta e não é repetida automaticamente. Reconciliação exige autorização do Core, evidência e auditoria; nunca submete novamente.

## Parsing e anexos

O parser limita mensagem bruta a 4 MiB, texto a 60 mil caracteres, anexos a 16 e cada anexo a 2 MiB. Não grava anexos. Retém nome reduzido, tipo, tamanho e hash; o transporte/persistência de bytes, antivírus, política de retenção e apresentação segura continuam por definir. A redução HTML é sanitização básica para texto, não renderização HTML segura.

## Migrations e recuperação

As migrations v1–v10 são exclusivamente fixtures de esquema sintético. O runner controla as suas ligações, valida sequência, hashes, objetos e FKs. Cada versão e respetiva entrada do ledger são confirmadas na mesma transação. `_validate_ledger()` lê as relações no mesmo snapshot SQLite (G16.2), sem mudar a aplicação das migrations. Não existe mecanismo operacional para aplicar estas migrations a uma base do BO.

Na implementação persistente, falha antes do commit deve permitir retoma idempotente; uma tentativa SMTP incerta deve manter reserva bloqueada para reconciliação. Não apagar ou mover mensagens de origem automaticamente.

## Testes e comandos

Executar a suite completa no ambiente G9 da worktree:

```powershell
.\dev\test.ps1
```

O runner usa Python isolado e guardas de laboratório. Testes que requerem Linux Engine são ignorados no Windows. O código novo tem testes unitários sintéticos para ingestão, parsing, duplicados, concorrência, isolamento, rejeição, saída, falha de enqueue, estados incertos e reconciliação.

## Condições antes de integração/ativação

- Implementar adaptador de persistência durável sobre o esquema aprovado e transações Core/Support reais.
- Rever o contrato de confiança para resultados de autenticação recebidos do servidor; se a proveniência não for demonstrável, manter triagem obrigatória.
- Implementar transporte IMAP e submissão SMTP/JMAP sob controlo de Maily, com paginação e recuperação UIDVALIDITY.
- Rever anexos, malware, privacidade, quotas, limites por identidade/ticket e retenção.
- Integrar com rotas Support sem perder uma resposta web quando enqueue falha; testar permissões, CSRF, vistas e revogação no Flask.
- Injetar o adapter Core para identidade de email/contactos e o Unit of Work partilhado de Support; Core API v1 não define estes dois contratos específicos.
- Executar auditoria independente, plano de migrations/backups/rollback e autorização operacional específica.

Até esses pontos, o gateway está preparado ao nível de contratos e ensaios sintéticos, mas não está funcionalmente integrado ou pronto para processar clientes.

## Comunicação entre módulos

O gateway usa chamadas tipadas através de ports e uma transação Unit of Work partilhada com o adaptador Support. Não foi introduzido um barramento de eventos: a ingestão precisa de atomicidade entre reserva, associação/criação, mensagem e auditoria; eventos assíncronos exigiriam uma transactional outbox no Core e não trazem benefício demonstrado nesta fase. Nenhum módulo Ticker importa implementações internas de Core, Maily ou Support.

O mapa de dependências e o grafo de imports estão em `ticker-email-gateway-dependencies.md`.
