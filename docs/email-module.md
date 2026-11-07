# Maily Email — arquitetura, estado e integração

## Âmbito e proveniência

Este documento descreve a implementação da branch `agent/maily`. O código e os testes desta worktree não provam paridade com o CT publicado.

- A evidência G19.5 consultada conclui que o hash publicado de `email_manager.py` não foi recuperado e que a presença do hotfix C7.1-F2 na publicação não foi confirmada. A candidata aceita o local-part e o endereço completo exato autorizado, normaliza com `casefold()` e continua sem executar a criação nessa rota.
- Não foi encontrada evidência G20 nesta worktree nem na evidência G19 consultada. Não se declara paridade publicada.
- O central `integration/bo-g4` permanece apenas referência de leitura. O contrato de autorização é importado de `clients.py`; não há cópia local de membership, delegation ou revocation.

## Componentes

1. `email_manager.py` contém as rotas de inventário, detalhe, DNS e portal do cliente. `StalwartAdapter` só oferece GET fixos, endpoint HTTPS validado, hostname/SNI fixo, timeouts, limites de resposta e projeções de campos. Campos fora da allowlist são recusados. `SimulatedCatalogueAdapter` só projeta o catálogo SQLite sintético durante o runner local.
2. `clients.py` é a autoridade para sessão, CSRF, associações, serviços Email, permissões individuais, memberships e delegações. O cliente só recebe caixas explicitamente associadas; uma associação de domínio não reclama todas as caixas remotas.
3. `mail_lab_engine.py` é o único motor transacional. Reutiliza journal, idempotência, reservas, auditoria e reconciliação. O `SimulatedProvider` é aceite apenas com `FLAREBO_LAB=1` e `current_app.testing`; o provider de escrita real exige a trava operacional e é recusado durante testes.
4. `settings.py` tem uma quinta trava para diagnóstico de ligação, `MAIL_CONNECTION_TEST_ENABLED=False`. A trava é verificada antes de instanciar o adaptador.
5. `stalwart_write.py` conserva as quatro travas de escrita independentes, todas fechadas por omissão. O laboratório não injeta, configura ou altera nenhuma delas.

## Laboratório no dashboard

`/dashboard/email/lab` e `/dashboard/client/email/lab` só respondem quando coexistem `FLAREBO_LAB=1`, `app.testing` e `app.config['MAIL_LAB_UI'] is True`. O runner `dev/run_local.py` liga esta opção na aplicação sintética, executada apenas em `127.0.0.1`, com rede e processos externos bloqueados.

O inventário do laboratório é uma projeção marcada `local_catalog`, sem GET Stalwart. As operações submetidas escolhem internamente a classe exata `SimulatedProvider`; nunca recebem provider, endpoint ou modo de transporte do browser. O formulário de cliente deriva `client_id` da sessão; o valor submetido é ignorado para autorização. O Superadmin tem de selecionar um cliente ativo e o motor continua a exigir a associação de domínio/serviço antes de criar caixas.

O laboratório expõe criação sintética de domínio sem associação automática, limites comerciais, criação de caixa, quota, password, aliases e eliminação controlada. A eliminação simulada exige confirmação e dependências resolvidas. Nenhuma ação do laboratório é apresentada como alteração Stalwart. A rota operacional C7 de validação do formulário continua separada e responde que a criação não está ativada.

As passwords existem apenas no pedido e memória do provider simulado durante a chamada. Não são postas em sessão, URL, journal, auditoria nem logs. O segredo temporário do fixture de criação é removido depois da verificação sintética. Os testes inspecionam todas as tabelas SQLite artificiais.

## Modelo e estados

O catálogo `email_domains`, `email_accounts` e `email_aliases` representa associações e estado local do BO. O inventário Stalwart é observado à parte e não cria automaticamente ownership no catálogo. `lab_mail_operations` guarda operações, parâmetros não secretos, estado, identidade remota confirmada quando aplicável e estado de credencial/autenticação; `lab_mail_operation_audit` e `email_audit` registam transições sem passwords.

Estados relevantes: `pending`, `confirmed`, `failed`, `uncertain`; o estado da identidade é separado (`unknown`/`confirmed`) e credencial/IMAP/SMTP têm estados próprios. Uma operação incerta mantém a reserva. Reconciliação usa leitura/recibo sintético e não repete POST/PATCH/DELETE. Uma criação remota confirmada após revogação fica rastreável como incerta e sem associação local.

`set_limits` usa `BEGIN IMMEDIATE`, considera alocações e reservas e rejeita limites abaixo do comprometido. Redução de quota requer utilização conhecida e atual e não fica abaixo da utilização. Migração aditiva do journal preserva linhas existentes; é exercitada apenas em SQLite sintética pelos testes. Nenhuma migração real foi executada.

## Capacidades e limites

Implementado e coberto com fixtures: inventário/lista/detalhe, filtros, quotas observadas, endereços adicionais candidatos a alias, DNS read-only, associação explícita, revogação multi-etapa, criação de caixa com credencial efémera, limites e reserva, idempotência, mudança de quota/password, aliases, eliminação de caixa simulada, timeouts, resultados incertos e reconciliação.

Ainda bloqueado/pendente: qualquer escrita real Stalwart; diagnóstico real de ligação enquanto a quinta trava estiver fechada; alteração de outros atributos da caixa; suspensão/reativação; catch-all; eliminação de domínio; confirmação de autenticação IMAP/SMTP real. Estes itens exigem contratos/API e autorização próprios. A consulta de principals não identifica necessariamente alias, catch-all ou estado de suspensão.

## Contrato de integração do dashboard

- Registar apenas `email_manager.bp` e `settings.bp`; preservar as rotas centrais e as verificações Core.
- As rotas Superadmin usam `clients.admin_required()`; as rotas de cliente usam `clients.require_client_module('email', 'view'|'manage')` e associações existentes.
- Todas as mutações de formulário exigem `clients.csrf_required()`.
- O frontend não escolhe cliente autorizado, fornecedor, URL, identidade Stalwart nem estado operacional.
- Erros remotos são genéricos; respostas brutas e campos sensíveis nunca são apresentados.

## Validação

Executar `dev/test.ps1` na venv isolada Python 3.12. O runner cria SQLite temporária sob a própria venv, limpa configuração herdada e bloqueia sockets, subprocessos e acessos SQLite fora do sandbox. Os testes de Linux do File Manager são ignorados no Windows. Sete testes históricos de escrita direta no `email_manager` permanecem ignorados porque os contratos operacionais antigos continuam bloqueados; testes ativos no motor e transporte cobrem as operações simuladas. Esta suite não valida CT, Stalwart real ou paridade da release publicada.

## Manifesto de integração seletiva

O delta desta entrega está limitado aos ficheiros abaixo. A integração central pode selecionar os itens Mailservice sem substituir o core partilhado:

| Ficheiro | Conteúdo | Limite de integração |
|---|---|---|
| `email_manager.py` | Adaptador de leitura do catálogo sintético e rotas isoladas do laboratório | Preservar as rotas existentes; `StalwartAdapter` continua sendo a fonte real fora do fixture |
| `mail_lab_engine.py` | Auditoria da alteração de limites e remoção de código legado inalcançável | Reutiliza o diário/transações atuais; não introduz um segundo motor |
| `templates/email_lab.html` | Interface PT/EN para operações exclusivamente sintéticas | Não deve ser publicada com o runner/configuração de laboratório |
| `templates/email.html` | Indicação da origem e acesso condicionado à interface de laboratório | Manter o formulário C7 e a validação C7.1-F2 existentes |
| `templates/client_email.html` | Origem dos dados e DNS não consultado no catálogo sintético | Isolamento continua no handler Core |
| `templates/email_domain.html` | Rótulo da origem do inventário de detalhe | Distinguir catálogo local de observação remota |
| `dev/run_local.py` | Fixture de domínio/caixa sintéticos e ativação exclusiva da UI no runner | Nunca reutilizar em serviço operacional |
| `tests/test_email_lab_routes.py` | Testes de rota, isolamento, journal e ausência de segredos | SQLite descartável e provider sintético |
| `tests/test_c71_superadmin_form.py` | Regressão da normalização exata do endereço C7.1-F2 | Não alarga a allowlist operacional |
| `docs/email-module.md` | Arquitetura, limites, testes e este manifesto | Documentação de integração |

Não foram alterados `auth.py`, `clients.py`, `settings.py`, `stalwart_write.py`, `tool_catalog.py`, Support/Tickets nem os ficheiros da worktree central. Não integrar a interface interativa de laboratório num serviço: a configuração `MAIL_LAB_UI` e o runner são apenas para execução local isolada.
