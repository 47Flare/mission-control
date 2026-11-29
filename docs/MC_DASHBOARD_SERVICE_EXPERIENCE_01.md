# MC-DASHBOARD-SERVICE-EXPERIENCE-01

## Alterações

- `/dashboard/client/services` passou a usar o Shell oficial (`_nav.html` e `preferences.js`): pesquisa, dock, perfil, tema e idioma permanecem sob controlo do Core.
- Os cartões são derivados das associações ativas da conta, do estado do plugin, da navegação declarada pelo manifesto e da decisão de autorização do Core. O endpoint é resolvido pela rota Flask declarada; não se constroem URLs de plugin a partir de dados do cliente.
- A apresentação usa nomes funcionais PT/EN. Uma associação `unprovisioned` só recebe «Por configurar» se o plugin declarar uma entrada de navegação de configuração. A falta de recursos, por si só, não cria esse estado.
- O Dashboard e a pesquisa do cliente omitem menus de plugins sem serviço ativo associado à conta selecionada.
- A ficha administrativa da conta liga apenas a navegação associada aos serviços ativos. A configuração global `maily.settings.mail` continua na área global e deixou de aparecer como serviço do cliente.

## Entradas dos plugins e limitações

Estado consultado no Plugin Manager em 29-11-2026: Backup Manager 1.3.3, Domain Watcher 0.2.6, Maily 1.8.1, Servers Manager 1.5.15, SFTP Manager 0.3.5 e SQL Manager 0.7.24. A composição também inclui `core2-reference` e Ticker.

- Maily 1.8.1 declara a entrada cliente `maily.client-email`; a ficha administrativa continua a usar `maily.email` para a ação contextual e não expõe `maily.settings.mail`.
- Backup Manager 1.3.3 declara `backup.client` para clientes.
- SFTP Manager 0.3.5 declara `/sftp-manager/`, protegido por `sftp-manager:view`; a decisão de autorização do Core e a autorização da rota continuam obrigatórias.
- SQL Manager 0.7.24 declara `/sql-manager`, protegido por `sql-manager:view`; a rota do plugin mantém as suas próprias verificações.
- Domain Watcher 0.2.6 não declara navegação. O cartão associado, se existir, fica «Indisponível» e sem ligação até haver uma entrada oficial para clientes.
- Servers Manager 1.5.15 declara a rota com o papel `superadmin`; não é apresentada como ferramenta de cliente.

O Core não cria operações de provisionamento nem disponibiliza atalhos para as entradas ausentes. Um estado «Disponível» significa que existe associação ativa, plugin aplicado, entrada oficial resolvida e autorização aprovada; o destino continua a validar cada pedido.

## Verificação

- Testes focados de serviços, isolamento de conta, decisão de autorização, estado não provisionado e separação entre serviço Maily e configuração global de email.
- Testes de Shell e rotas Core: 68/69 aprovados. O único teste falhado (`test_g53_core_lab_subject_identity_matches_host_authority`, espera 302 mas recebe 303) falha igualmente na branch-base `feature/mc-core-permissions-ux-03`, sem as alterações desta missão.
- `py_compile` e `git diff --check` aprovados.
- A validação foi local, com dados sintéticos; não representa prova de navegação visual no Chrome autenticado nem de funcionamento E2E real dos plugins.

## DEV e reversão

O publicador oficial `MC-DEVOPS-CORE-01` promoveu a release `atlas-dashboard-service-experience-01-e257b57` a partir de `atlas-mc-permissions-ux-03-f51cda9`. A promoção confirmou health do Core e Gateway, heartbeat do worker e registo de auditoria.

- Backup consistente: `/opt/47flare-core-standalone/private-backups/core-atlas-dashboard-service-experience-01-e257b57-20261129T135409Z`.
- Referência de rollback: `/opt/47flare-core-standalone/current-rollback-atlas-dashboard-service-experience-01-e257b57`.
- Overlay publicado SHA-256: `a05b0fde6d81e8bb98ee0f8012ac24a4aa3483f36912a8dc0af857a7f7a85f9b`.
- Promotor host-owned SHA-256: `5a8349e6e4d8902cf795c18a3a255ec5e6a751714541ff72dd62371e82c3c423`.

Após a promoção, `plugin-dev.ps1 status` confirmou a release acima, Core e worker ativos, `PUBLIC_HEALTH 200` e os oito plugins Desired=Applied: Backup Manager 1.3.3, Core2 Reference 1.0.0, Domain Watcher 0.2.6, Maily 1.8.1, Servers Manager 1.5.15, SFTP Manager 0.3.5, SQL Manager 0.7.24 e Ticker 1.4.5. O publicador também confirmou health do Gateway.

O Chrome controlável tinha uma sessão Superadmin. A navegação limpa para `/dashboard/client/services` devolveu HTTP 401, pelo que não foi feita autenticação artificial nem foi possível comprovar visualmente a jornada de cliente nesta sessão. A cobertura local e a promoção validam o código e o runtime; a validação autenticada do fluxo de cliente, isolamento A/B e destinos reais de plugin permanece pendente de uma sessão legítima de uma conta sintética.
