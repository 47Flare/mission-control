# G48-V — Dashboard/UI: monitorização read-only na shell modular

## Estado

- Branch/worktree: `feature/g48-dashboard-functions` / `C:\Users\Montas\Documents\47flare\worktrees\integration-bo-g48-vega`.
- Base inicial: `4b6bfd8f23b9b9b1a668147c80f5a6f3d2a34cc9`.
- Dependência de contrato integrada localmente: Nexus `cb2e448111cce5d9c2a0046a133827c583ef12b3`, `13ab2f3f1cfb4f7ffa94140118dd2b6b68289d81` e `b1c91ffffe72120e5806f820bfcd33845c83a2a3` (módulo opt-in, `read_only=True` e política global exclusiva de Superadmin).
- Commits Vega existentes: `4ab196e` (inventário/segurança de navegação), `0b65bb7` e `b77e192` (cherry-picks das dependências Nexus). Apresentação e testes desta entrega: `66b3630`. Correção de autorização Nexus incorporada: `b9d3b6b`.
- Commit Nexus de segurança incluído nesta branch Vega como `b9d3b6b`; verificado localmente.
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
| Delegado/cliente | DESATIVADO | As rotas globais usam `admin:monitoring-view`; testes com `LegacyAuthorization` real provam 403 para cliente/delegado, incluindo grant `monitoring:view`, antes de consultar o provider. |
| Activity, email, ficheiros e bases de dados | NÃO VERIFICADO | Fora do contrato novo e sem comparação representativa nesta entrega. |
| Support/tickets | PARCIAL | Permanece no caminho modular existente; sem alterações aqui. |
| Monitorização real | DESATIVADO | Não há provider real, SSH, comando de monitorização ou escrita operacional no módulo integrado. |

## Funcionalidades migradas

- O template `domains.html` tem ramo explícito `read_only`: apresenta estado, hora da verificação e incidentes, sem formulários de alertas, destinatários ou associação. Quando o sinalizador está ausente/falso, o ramo legacy continua a renderizar os controlos preexistentes.
- A vista de incidentes não apresenta identidade do cliente nem erro técnico no endpoint modular `legacy_monitoring.incident`.
- Menu e pesquisa usam o catálogo de navegação da shell em páginas modulares montadas fora da landing page.
- Links associados a rotas Core consultam a autorização central para a permissão da rota; rota negada é retirada do menu/catálogo e continua protegida pelo guard backend.
- A pesquisa e o menu não anunciam as rotas administrativas quando a decisão central nega `admin:monitoring-view`.

## Testes HTTP

Ambiente sintético com `FLAREBO_LAB=1`, `FLAREBO_BOOTSTRAP=modular`; provider sem rede e sessão/CSRF de teste.

- Integração específica G48 + módulo Nexus: **23 testes passaram** (inclui o guard Core e a rejeição de identidades cliente/delegado).
- Regressão G48, G47, catálogo, pins e composição modular: **59 testes passaram**.
- Cobertura inclui apresentação read-only, preservação de formulários no modo legacy, permissão central negada, rota GET, plugin ausente/desativado, provider indisponível/stale, incidente inexistente e ausência de rotas POST de monitorização.
- `git diff --check` passou.

## Integração de composição pelo Inter

O Inter integrou `legacy_monitoring_sources()` em `core/dashboard.py` com `include_legacy_monitoring=False` por omissão. A ativação exige simultaneamente `include_legacy_dashboard=True`, `host_config["FLAREBO_LAB"] == "1"` e o port sintético completo `legacy-monitoring-monitor`. O manager recebe a fonte e a allowlist explicitamente; não há fallback para SSH, rede ou provider real.

`tests/test_g48_dashboard_monitoring_composition.py` testa o factory integrado: ausência por omissão, rejeição de configuração fora do laboratório, provider obrigatório e duas rotas de leitura GET com dados sintéticos; POST de alerts/recipients continuam 404. O teste correu no factory de composição integrado, sem alterar o runner operacional `dev/run_local.py`. A comparação HTTP independente do Prism confirmou dois GET funcionais para Superadmin e recusas para os outros três perfis. A ativação não é automática nem está ligada em qualquer runner operacional.

## Dependências e instruções para Inter

1. A montagem opt-in e o port obrigatório foram implementados pelo Inter no Core de composição; o default permanece desativado.
2. `admin:monitoring-view` fica reservado a Superadmin e foi validado com `LegacyAuthorization` real, incluindo cliente/delegado com a permissão genérica `monitoring:view`.
3. Continuam pendentes a decisão e autorização próprias para qualquer ativação operacional e a comparação exaustiva das restantes rotas legacy.
4. A integração seletiva preservou a origem Nexus e não aplicou merge integral.

## Limitações

- A comparação do Prism é uma prova HTTP local sintética e não ativa o handler legacy operacional nem `monitor_command`/SSH. O caminho testado pelo Inter usa somente port sintético.
- A interface está montada no factory Core quando explicitamente pedida, mas o runner normal continua sem essa opção; isto não é funcionalidade operacional nem prova de paridade global.
- `LegacyAuthorization` real prova que cliente/delegado recebem 403, inclusive com grant `monitoring:view`; não recebem acesso global a monitorização.
- Outras áreas administrativas do inventário não foram migradas nesta entrega.
- O catálogo mostra o estado de interface definido por metadata existente; não implica que o provider de monitorização esteja operacional. As rotas continuam a responder indisponível/404 se o contrato falhar.
