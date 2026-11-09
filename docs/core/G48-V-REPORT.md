# G48-V — Dashboard/UI: monitorização read-only na shell modular

## Estado

- Branch/worktree: `feature/g48-dashboard-functions` / `C:\Users\Montas\Documents\47flare\worktrees\integration-bo-g48-vega`.
- Base inicial: `4b6bfd8f23b9b9b1a668147c80f5a6f3d2a34cc9`.
- Dependência de contrato integrada localmente: Nexus `cb2e448111cce5d9c2a0046a133827c583ef12b3` e `13ab2f3f1cfb4f7ffa94140118dd2b6b68289d81` (módulo opt-in de leitura e flag `read_only=True`).
- Commits Vega existentes: `4ab196e` (inventário/segurança de navegação), `0b65bb7` e `b77e192` (cherry-picks das dependências Nexus). Alterações de apresentação e testes desta entrega ainda estão por commitar.
- Sem push, publicação, credenciais, dados reais ou chamadas a serviços externos.

## Inventário de paridade

Estados referem-se ao caminho modular local e à evidência disponível nesta branch; não equivalem a uma comparação completa de produção.

| Área | Estado | Observação |
|---|---|---|
| Shell, menu e pesquisa | PARCIAL | A shell modular mantém o catálogo existente; páginas de monitorização reutilizam menu e pesquisa com disponibilidade de GET e autorização Core. |
| Monitorização de domínios | PARCIAL | `/dashboard/domains` usa a página legacy existente em modo de leitura; sem alterações de alertas ou associações. Requer fonte opt-in e provider host. |
| Incidentes | PARCIAL | `/dashboard/incidents/<id>` renderiza o template existente, ocultando identidade do cliente e detalhe técnico na vista modular. Não há mutação. |
| Configuração de domínios | IMPLEMENTADO | `/dashboard/domain-config` é a interface já montada de DNS/configuração pretendida; não representa estado de monitorização. |
| Pesquisa, pins e ações rápidas | PARCIAL | Catálogo comum já existente; a nova integração publica o item de monitorização na pesquisa/menu. Pins e quick actions dependem da disponibilidade da rota e catálogo autorizado existentes. |
| Clientes/contas, alojamentos, servidores, PHP e recursos | PARCIAL | Existem interfaces/catálogos anteriores, mas não foi feita comparação funcional exaustiva de cada handler legacy nesta entrega. |
| Delegado/cliente | NÃO VERIFICADO | Os testes desta integração exercitam apenas Superadmin sintético. Não foi criado acesso de monitorização para cliente/delegado. |
| Activity, email, ficheiros e bases de dados | NÃO VERIFICADO | Fora do contrato novo e sem comparação representativa nesta entrega. |
| Support/tickets | PARCIAL | Permanece no caminho modular existente; sem alterações aqui. |
| Monitorização real | DESATIVADO | Não há provider real, SSH, comando de monitorização ou escrita operacional no módulo integrado. |

## Funcionalidades migradas

- O template `domains.html` tem ramo explícito `read_only`: apresenta estado, hora da verificação e incidentes, sem formulários de alertas, destinatários ou associação. Quando o sinalizador está ausente/falso, o ramo legacy continua a renderizar os controlos preexistentes.
- A vista de incidentes não apresenta identidade do cliente nem erro técnico no endpoint modular `legacy_monitoring.incident`.
- Menu e pesquisa usam o catálogo de navegação da shell em páginas modulares montadas fora da landing page.
- Links associados a rotas Core consultam a autorização central para a permissão da rota; rota negada é retirada do menu/catálogo e continua protegida pelo guard backend.
- A pesquisa e o menu não anunciam as rotas administrativas quando a decisão central nega `monitoring:view`.

## Testes HTTP

Ambiente sintético com `FLAREBO_LAB=1`, `FLAREBO_BOOTSTRAP=modular`; provider sem rede e sessão/CSRF de teste.

- Integração específica G48 + módulo Nexus: **21 testes passaram**.
- Regressão G48, G47, catálogo, pins e composição modular: **57 testes passaram**.
- Cobertura inclui apresentação read-only, preservação de formulários no modo legacy, permissão central negada, rota GET, plugin ausente/desativado, provider indisponível/stale, incidente inexistente e ausência de rotas POST de monitorização.
- `git diff --check` passou.

A página HTTP foi exercitada com app Core sintética que instala a shell e o source Nexus, mas ainda não com o source ligado pelo runner local real. Essa montagem está fora desta frente: Inter indicou que fará a opção/montagem no host `core/dashboard.py`, que não alterei.

## Dependências e instruções para Inter

1. Montar `legacy_monitoring_sources()` opt-in na composição modular e injetar a porta obrigatória `legacy-monitoring-monitor` apenas quando existir um provider aprovado.
2. Manter `monitoring:view` na autorização central das rotas e provider de laboratório sintético; se o provider estiver ausente, deixar o plugin indisponível sem fallback de rede.
3. Depois da integração de host, executar `FLAREBO_BOOTSTRAP=modular` no entrypoint local e acrescentar/confirmar teste HTTP do runner real para `/dashboard/domains` e `/dashboard/incidents/<id>`.
4. Rever commits locais desta branch, especialmente os cherry-picks de contrato Nexus, antes de consolidar.

## Limitações

- Não há comparação representativa com bootstrap legacy executada por este agente; o handler legado de monitorização consultava `monitor_command`/SSH e não foi ativado. A comparação segura feita aqui é dos templates legacy reutilizados, do contrato read-only sintético e dos guards Core.
- Não foi validado acesso Superadmin/cliente/delegado através do runner modular real; clientes e delegados não recebem permissões novas.
- Outras áreas administrativas do inventário não foram migradas nesta entrega.
- O catálogo mostra o estado de interface definido por metadata existente; não implica que o provider de monitorização esteja operacional. As rotas continuam a responder indisponível/404 se o contrato falhar.
