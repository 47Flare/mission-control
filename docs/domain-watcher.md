# Domain Watcher — utilização e estado da implementação

## Estado

Este package implementa serviços de domínio, verificações DNS TXT, configuração e execução pontual HTTP/HTTPS, classificação de observabilidade, incidentes, manutenção, preferências, rotas SDK v1 e testes com adapters artificiais. Está em branch de desenvolvimento.

**Não está operacional no Atlas.** Não há ainda uma store oficial, worker supervisionado nem encaminhamento oficial de eventos/notificações ligado. A composição Core deve fornecer as portas `plugin_ports["domain-watcher"]` validadas pelo plugin; a ausência de adapters essenciais impede o registo. O scheduler é opcional e, quando presente, regista uma callback periódica sem criar loops locais. Ver [proposta de contratos ao Core](domain-watcher-core-contract-proposal.md).

## Fluxo de domínios

O Superadmin regista pelo serviço/rota administrativa sem DNS e pode associar/desassociar contas, mantendo histórico. Para um utilizador, `POST /domain-watcher/domains/verification` com `{"domain":"cliente.pt"}` devolve o nome `_47flare-verification.cliente.pt` e o valor TXT temporário. Depois de publicar o TXT, `POST /domain-watcher/domains/verification/confirm` confirma-o através do adapter DNS. O desafio é aleatório, armazenado como hash, associado à conta, válido por uma hora e inutilizado ao confirmar. Conflitos exigem transferência administrativa explícita.

O browser não define a conta do cliente: esta deriva de `Identity.account_id`. Rotas de cliente filtram domínio/monitor por essa conta; rotas administrativas exigem permissão Core e papel `superadmin`.

## Monitorização

O endpoint de criação é `POST /domain-watcher/domains/{domain_id}/monitors` (URL, intervalo, timeout e códigos aceitáveis). A configuração inicial é 60 segundos, 10 segundos e 200–399. O runner invocável `MonitorEngine.run_once()` não depende de scheduler e não corre dentro de ciclos web. Cada redirect volta a validar esquema, porta e todos os IPs resolvidos. A implementação HTTP liga ao IP validado e mantém Host/SNI e validação TLS. A página do menu é responsiva e apresenta inventário/estado; as rotas mutáveis são API JSON e mantêm a proteção CSRF central do host.

São necessários pelo menos três controlos independentes e maioria saudável para observar. Sem maioria, grava `UNKNOWN`, não consulta monitores e não abre incidentes. Falhas do URL contam como offline após duas observações; sucesso recupera após duas. Janelas UTC são intervalos semiabertos, preservam incidentes e marcam eventos com `notifications_suppressed`; a entrega Atlas ainda tem de honrar essa marca. Preferências administrativas têm precedência sobre a escolha individual.

## Limites de segurança e operação

- Portas HTTP/HTTPS padrão apenas; sem userinfo, IP privado/reservado, loopback ou link-local.
- Timeout, tamanho do corpo, redirects e intervalos são limitados.
- Testes não contactam domínios reais, DNS público, email nem serviços Atlas.
- O sink de evento é uma porta estruturada. Entrega e seleção de destinatários continuam pendentes do serviço Atlas.
- A store de testes em `tests/domain_watcher_fakes.py` é artificial e não é selecionada pela composição do plugin.
- A rota manual `POST /domain-watcher/admin/monitor/run-once` destina-se a diagnóstico controlado; não substitui o scheduler.
- O estado público ainda depende de estado persistido pelo adapter; retenção, migrações e histórico durável são tarefas do contrato oficial de store.
