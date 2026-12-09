# Security Watcher — arquitectura inicial

## Base de integração

- Atlas DEV: release `atlas-patricia-associations-e709a51`, código `e709a518679ce59ce8435266862d13b469a15a15`.
- Plugin Contract v1.0 / Core API 1.1.0, manifesto e lifecycle Core.
- Dados do plugin apenas na store isolada `core.plugin_storage`; alterações de schema por `store.migrate()`.
- Sincronização apenas por tarefas `periodic_tasks` executadas pelo worker dedicado do Core. Nenhum scheduler, worker ou fila próprios.
- UI e APIs nativas via blueprint Core, protegidas por autorização Core e verificação defensiva de role Superadmin no backend; mutações usam CSRF Core. Não depende do Gateway Host.
- A página obtém o token pelo helper Jinja público `core_csrf_token()` do Core; a interface envia `X-CSRF-Token` em POST/PUT/PATCH/DELETE. O plugin não gere sessão nem valida CSRF por conta própria.
- Configurações pelo schema declarativo Core. A chave NVD é opcional, declarada secret e só lida pelo provider do Core; endpoints não aceitam chaves ou URLs introduzidas pelo utilizador.

O worker e o contrato de tarefa periódica foram confirmados com Atlas. A operação no DEV depende de o host aprovar a distribuição e allowlistar `core.plugin_storage`; o plugin falha fechadamente sem essa porta. A tarefa declarada corre a cada 300 segundos, mas cada invocação processa uma única fonte/página para caber na lease e distribuir carga. A sincronização manual grava um pedido na store e é retomada pelo worker Core; não há scheduler, fila ou thread próprios. Uma fonte com erro tem intervalo mínimo de retry de 15 minutos.

## Conceitos de domínio

- **Vulnerabilidade canónica**: entidade CVE identificada pelo ID CVE. Guarda identidade e relações entre identificadores; campos enriquecidos continuam atribuídos a observações de fonte.
- **Aviso de segurança**: publicação de uma fonte ou fabricante, com identidade interna estável e independente da existência de CVE. Um aviso pode relacionar-se com várias CVEs e uma CVE com vários avisos. `source_status` distingue registos activos de avisos que deixaram de estar publicados ou foram removidos do snapshot; a UI conserva e assinala os estados não activos.
- **Observação de fonte**: payload estruturado, hash, URL, timestamps de fonte e importação, e valores normalizados atribuídos àquela fonte.
- **Estado pessoal**: chave `(subject_id, advisory_id)` para leitura, favorito, arquivo, relevância e notas. Uma atualização posterior que relacione uma CVE não troca `advisory_id`; notas e histórico sobrevivem.
- **Produto**: catálogo global configurável, com fabricante/projeto e aliases explícitos. A correspondência não usa apenas texto livre.

IDs internos de aviso são determinísticos a partir de `(source_id, source_advisory_key)`. Se a fonte não disponibilizar um ID, usar hash estável do conteúdo de identidade documentado, sem incorporar campos voláteis. Nunca fundir dois avisos apenas porque partilham a CVE.

## Persistência proposta

1. `products`, `product_aliases`, `product_packages`, `product_identifiers`: catálogo global configurável, aliases, packages e identificadores CPE revistos. Defaults são semeados só na primeira instalação e alterações Superadmin sobrevivem ao lifecycle.
2. `vulnerabilities`: CVEs canónicas (`cve_id` único), datas CVE e estado; não contém versão instalada.
3. `security_advisories`: identidade interna, fonte, chave externa, URL e datas distintas: `disclosed_at`, `source_published_at`, `source_modified_at`, `first_imported_at`, `last_imported_at`.
4. `advisory_vulnerabilities`: relação N:M entre aviso e CVE, com provenance da ligação e timestamps. `advisory_products`: relação direta aviso-produto para avisos do fabricante sem CVE.
5. `vulnerability_observations` e `advisory_observations`: JSON estruturado com limite de tamanho, hash, campos interpretados e `observed_at`.
6. `affected_versions`: produto/pacote/ecossistema, release, intervalos originais e versão corrigida como afirmação de fonte; não normalizar backports para ranges upstream ambíguos.
7. `score_observations`: fonte e versão de CVSS, vetor e score; EPSS, percentil e data do score.
8. `known_exploitation`: observação KEV com data de adição, ação exigida, prazo e flags CISA.
9. `advisory_changes`: histórico de alterações relevantes com fonte e campos alterados.
10. `user_advisory_state` e `user_advisory_history`: preferências e auditoria pessoal por subject pseudonimizado pelo Core quando suportado; nunca por email.
11. `source_sync_state` e `source_health`: cursor, janela temporal, início/fim da última tentativa, sucesso, latência e código de erro sanitizado.

Tudo fica na store privada do plugin. Payload original tem limite de tamanho, JSON sem conteúdo executável e apresentação sempre escapada. Indexar CVE, fonte/chave externa, datas, produto, severidade e flags KEV.

## Adaptadores aprovados para a primeira fase

| Adaptador | Contrato e estratégia | Autoridade principal |
|---|---|---|
| CVE Program | CVE List V5 oficial; `cves/deltaLog.json` é lido em streaming (cap 40 MB), alterações só são enfileiradas se o CVE já foi descoberto por NVD/trackers, e oito detalhes são processados por ciclo. A fila é idempotente e persistente; watermark avança apenas depois do log completo e mantém retoma após falha. O deltaLog oficial retém normalmente 30 dias, portanto indisponibilidade superior exige reconciliação pelo backfill NVD; não usamos CVE Services autenticado de escrita. Registos cuja CNA seja explicitamente `Linux` e declare `vendor/product=Linux` alimentam o aviso upstream Linux Kernel; o backfill candidato inicial exige que o mapeamento de produto venha do NVD. | Identidade, descrição, estado, datas, containers CNA/ADP e affected do registo CVE. |
| NVD | CVE API 2.0: backfill desde 1999 por janelas `pubStartDate/pubEndDate` de até 120 dias e páginas de 2.000, cursor retomável por janela/página. Depois do backfill de publicação, varre `lastModStartDate/lastModEndDate` desde o início do bootstrap em janelas de até 120 dias, antes de estabelecer o watermark live com sobreposição de duas horas; páginas sem progresso falham sem avançar cursor. API key é opcional via secret Core. | CVSS, CPE e afirmações CPE/pacote apenas para correspondências explícitas do catálogo. |
| CISA KEV | Snapshot JSON oficial, validar schema, guardar entradas e `catalogVersion` como avisos estáveis por CVE. Limites de registos usam offset persistido por versão do catálogo, para o snapshot seguinte retomar ou reiniciar se a versão mudar. | Inclusão explícita no KEV, data e ação CISA. |
| FIRST EPSS | API por lotes de até 200 CVEs por ciclo, com cursor lexicográfico, guardando scores datados e históricos. | Probabilidade EPSS, percentil e data. |
| Debian Security Tracker | JSON público completo do Security Tracker transmitido em streaming, `If-Modified-Since`/`Last-Modified` e correspondência exata para packages configurados. | Pacote, release Debian e estado/fix Debian, incluindo backports. |
| Debian DSA/DLA | Listas estruturadas oficiais do security-tracker em Salsa (`data/DSA/list` e `data/DLA/list`), HTTPS/ETag. Deduplica revisões pelo ID base e conserva a revisão mais recente; avisos e CVEs têm relação N:M. Fila persistente limita o processamento a oito avisos por lease; claims fix só são geradas quando pacote fonte, release, CVE e versão constam no mesmo aviso. | Datas, CVEs explícitas, pacote fonte e versões Debian corrigidas por release; sem gravidade presumida. |
| Ubuntu OSV | OSV `querybatch` (IDs/datas) seguido de `/v1/vulns/{id}`; paginação por `next_page_token`, cursor e até 10 detalhes por ciclo. Ecosistemas predefinidos: `Ubuntu:22.04:LTS`, `Ubuntu:24.04:LTS`, `Ubuntu:26.04:LTS`. | CVEs, package/release e ranges OSV; identidade de aviso OSV permanece estável quando uma CVE aparece depois. |
| Ubuntu USN / OpenVEX | RSS oficial `ubuntu.com/security/notices/rss.xml` identifica avisos recentes; um índice completo e imutável vem da árvore `vex/usn` do repositório oficial Canonical através da API GitHub, e cada detalhe vem do JSON OpenVEX correspondente. O worker verifica ETag no diretório, valida a árvore não truncada, guarda SHA upstream por USN e enfileira apenas ficheiros novos ou revistos; oito avisos por lease numa fila privada durável. | ID/revisão USN, data RSS quando disponível, aliases CVE e PURLs com pacote, build corrigida, arquitetura e distro/canal. Avisos históricos encontrados apenas no arquivo têm data de publicação desconhecida e exibem ID/title sem inventar uma data. Uma statement com várias CVEs fica ligada a todas, mas não gera claims CVE↔package ambíguas. Claims de fix exatas só são projetadas para statements com uma CVE; OpenVEX não fornece severidade. |
| FreeBSD base | Índice oficial HTML paginado por cursor de identidade, com `.asc` assinado por advisory; oito detalhes por ciclo. CVEs e correções de branch vêm do cleartext do advisory, preservando a mensagem PGP original e declarando que a assinatura não é verificada pelo plugin. Não usar isto como cobertura da coleção Ports. | Advisories SA, CVEs múltiplas, data anunciada, branches e versões corrigidas do FreeBSD base. |
| Apache HTTP Server | [Snapshot oficial JSON CVE](https://httpd.apache.org/security/vulnerabilities-httpd.json) | O ledger publicado mistura registos CVE 4 legacy e CVE 5; só estados `PUBLIC`/`PUBLISHED` e o vendor/product exactos Apache são avisos activos. Estados não publicados não criam avisos novos; se um ID já importado passar a `READY`/`REVIEW`/`DRAFT`, o aviso é marcado `unpublished`, perde relações/claims operacionais e mantém observações/estado pessoal. IDs activos que desapareçam do snapshot ficam `withdrawn`. ETag/Last-Modified condicionam downloads; snapshot alterado substitui uma fila persistente processada em lotes de oito, com cursor durável antes de cada batch. Operadores CVE 4 `?=` e `!<` permanecem no payload original, sem intervalo projectado; CVE 5 só aceita `semver` com limites claros; versão única sem limites é um ponto exacto e não gera fix inferido. Severidade guarda enumeração explícita do fabricante, incluindo `important`; não converte score nem inventa datas quando ausentes. Releases corrigidas só são associadas a ranges do mesmo ramo e dentro do limite semântico declarado. |
| FreeBSD Ports / VuXML | Snapshot oficial `vuxml.freebsd.org/freebsd/vuln.xml`, XML limitado a 20 MB, parsing streaming de 100 avisos por lease e ETag/Last-Modified. Remove o cabeçalho DTD conhecido antes do parser e rejeita declarações/referências de entidades externas; IDs UUID, pacote, comparadores e CVEs são validados. Revisões/cancelamentos reconciliam CVEs e fazem tombstone às claims antigas. | Identidade VuXML, CVEs explícitas, datas de descoberta/entrada/modificação e comparadores `ge/gt/le/lt/eq`. `eq v` é representado por limites inclusivos `introduced=v` e `last_affected=v`; não se inventa uma versão corrigida. Tags de comparador desconhecidas ou expressões `eq` combinadas com outros limites falham fechadamente. Nomes CAN históricos ficam em `other_vulnerability_names`, sem conversão automática em CVE. |

Um adaptador não pode substituir a afirmação de outro. As divergências permanecem visíveis por proveniência. Todos os endpoints são fixos em código/configuração aprovada, HTTPS, redirect limitado a hosts explicitamente autorizados, timeout/limite de bytes e sem cookies/headers de sessão.

## Produtos e associação

Os 14 produtos aprovados permanecem no catálogo inicial: Debian, Ubuntu, Proxmox VE, FreeBSD, OPNsense, Stalwart, Apache HTTP Server, Caddy, Nginx, PHP, MariaDB, OpenSSL, OpenSSH e Linux Kernel. Há adaptadores validados parcialmente para todos os produtos; a fonte oficial Proxmox é o thread HTML PSA, e FreeBSD base e Ports são fluxos distintos ligados ao produto FreeBSD. Não inferir cobertura completa de versões, releases, período histórico nem dos avisos dos restantes fabricantes.

Cada produto começa com aliases, packages e identificadores CPE revistos manualmente, guardados como dados editáveis pelo Superadmin. Consultas de aliases filtram pelo source ID e incluem aliases globais `catalog`; packages e identificadores CPE também são explícitos e fonte-específicos. Associações automáticas limitam-se a CPE do NVD com prefixo exato e a packages/release de Debian/Ubuntu que estejam no catálogo. Texto de título/descrição não é usado para associar produtos. Backports permanecem ligados ao release/package da distribuição.

## Fronteiras de segurança

- Rotas: leitura e mutações pessoais com policy Core `admin:*`, backend Superadmin-only e CSRF Core para mutações.
- Worker: só consulta endpoints públicos fixos, não comunica com hosts 47Flare, inventário, SSH ou serviços do node1.
- Falhas: checkpoint só avança após guardar as observações da página/transação correspondente; 404 isolado no CVE Program é checkpointado, falhas de transporte não avançam o cursor, e continuations mantêm o pedido manual até terminar. Uma fonte falhada não bloqueia as outras.
- Limites: uma fonte por invocação serializada pelo worker Core; limite de bytes, tempo, registos/página, retry de 15 minutos, User-Agent identificável e cursor retomável.
- Conteúdo externo: tratar como dado hostil; escapar HTML, links apenas `https`, rejeitar URLs internas/redirecionamentos fora de allowlist, sem renderer HTML externo.
- Risco: severidade CVSS, probabilidade EPSS e KEV são indicadores separados; sem inventário de versões, o produto não afirma exposição ou risco real da infraestrutura.

## Referências Core lidas

- `docs/core/PLUGIN_CONTRACT_V1.md`, `PLUGIN_SDK_V1.md`, `PLUGIN_CONFIGURATION_V1.md`.
- `core/contracts.py`, `core/plugins.py`, `core/plugin_storage.py`, `core/plugin_scheduler.py`, `core/plugin_worker.py`.
- `docs/AGENT_PLUGIN_DEVELOPMENT_AND_DEPLOY.md`.

## Referências oficiais das fontes

- [CVE List V5](https://github.com/CVEProject/cvelistV5), [CVE downloads](https://www.cve.org/Downloads).
- [NVD Vulnerability API](https://nvd.nist.gov/developers/vulnerabilities).
- [CISA KEV Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).
- [FIRST EPSS data](https://www.first.org/epss/data), [EPSS API](https://api.first.org/epss/).
- [Debian Security data](https://www.debian.org/security/index).
- [Ubuntu OVAL/API guidance](https://ubuntu.com/security/cves/about), [Ubuntu OSV guidance](https://documentation.ubuntu.com/security/security-updates/osv/).
- [FreeBSD Security Advisories](https://www.freebsd.org/security/advisories/), [VuXML database](https://vuxml.freebsd.org/), [Ports VuXML source](https://cgit.freebsd.org/ports/tree/security/vuxml/vuln.xml), [Porter's Handbook](https://docs.freebsd.org/en/books/porters-handbook/security/).

## Inventário oficial de fabricantes — cobertura e próximos marcos

Os adaptadores abaixo incluem implementação parcial para todos os 14 produtos. Páginas HTML/GitHub não são contratos estáveis e podem mudar sem aviso: cada parser é específico da fonte, tem fixtures, cursor e limite de resposta. Preservar identidade externa/proveniência; não fabricar datas ou intervalos quando a fonte não os fornece. Parcial validada não significa cobertura completa de períodos, releases, branches ou pacotes.

| Produto | Fonte oficial inicial | Forma / observações de integração |
|---|---|---|
| Debian | [Security Tracker JSON](https://security-tracker.debian.org/tracker/data/json), [DSA list](https://salsa.debian.org/security-tracker-team/security-tracker/-/raw/master/data/DSA/list), [DLA list](https://salsa.debian.org/security-tracker-team/security-tracker/-/raw/master/data/DLA/list) | JSON do tracker e listas DSA/DLA implementados. Listas são texto estruturado oficial com CVEs/pacote/release/fix, condicional por ETag e fila durável; a cobertura permanece limitada aos packages Debian mapeados no catálogo. |
| Ubuntu | [OSV](https://osv.dev/list?ecosystem=Ubuntu), [USN RSS](https://ubuntu.com/security/notices/rss.xml), [Ubuntu VEX data](https://documentation.ubuntu.com/security/security-updates/vex/) e [Canonical Ubuntu Security Notices repository](https://github.com/canonical/ubuntu-security-notices) | OSV é a fonte de histórico CVE/pacote; o índice OpenVEX oficial cobre avisos USN históricos e recentes. O adapter associa IDs de aviso e CVEs explícitas; PURLs fixas produzem claims apenas quando a statement contém uma CVE. Datas históricas sem campo estruturado de publicação ficam desconhecidas. |
| Proxmox VE | [Proxmox VE Security Advisories](https://forum.proxmox.com/threads/proxmox-virtual-environment-security-advisories.149331/) | Adaptador oficial HTML implementado por páginas XenForo 1–6, com PSA estável entre revisões, data e CVEs explícitas. Associa pacotes PVE reconhecidos e pacote partilhado `rrdcached` apenas quando a versão oficial tem sufixo `+pve`; não atribui severidade nem combina fix de PSA multi-CVE a cada CVE. Sem RSS/API estruturada; cada sincronização volta a percorrer as páginas publicadas e o parser precisa de fixtures contra drift. |
| FreeBSD | [Security Advisories](https://www.freebsd.org/security/advisories/), advisories PGP `.asc`, [VuXML](https://vuxml.freebsd.org/) e [source vuln.xml](https://cgit.freebsd.org/ports/tree/security/vuxml/vuln.xml) | Advisories assinados do sistema base e VuXML dos Ports são adapters distintos. VuXML preserva comparadores de pacote e evita CVE↔package cross-product quando o aviso contém vários CVEs e vários grupos de pacote. O projeto anunciou conversão experimental para OSV, ainda em validação; manter VuXML até existir feed OSV oficial operacional. |
| OPNsense | [Security advisories](https://github.com/opnsense/core/security/advisories) e [release notes](https://docs.opnsense.org/releases.html) | Adapter lê a página pública oficial do repositório, com cursor de paginação e detalhe GHSA; a API REST de listagem devolveu 404 sem autenticação nesta execução. A associação aviso-produto também cobre GHSA sem CVE. |
| Stalwart | [GitHub Security Advisories](https://github.com/stalwartlabs/stalwart/security/advisories) | Adapter lê a página pública oficial e detalhe GHSA por cursor; limitações da API REST sem autenticação iguais às de OPNsense. |
| Apache HTTP Server | [Vulnerability JSON snapshot](https://httpd.apache.org/security/vulnerabilities-httpd.json) e [security index](https://httpd.apache.org/security/) | Adaptador oficial estruturado cobre os schemas CVE 4 legacy e CVE 5. Só publica avisos para estados `PUBLIC`/`PUBLISHED`, product match exacto, severidade vendor enumerada e ranges reconhecidos; operadores `?=`/`!<` ficam raw-only. ETag/Last-Modified + fila durável fazem a importação retomável. A cobertura efectiva é medida/documentada no validation report. |
| Caddy | [GitHub Security Advisories](https://github.com/caddyserver/caddy/security/advisories) | Adapter lê listagem/detalhes HTML oficiais; guarda data e severidade textual e mantém intervalos literais, sem achatar comparadores como `<=`. |
| PHP | [GitHub Security Advisories](https://github.com/php/php-src/security/advisories) | Adapter lê a listagem e os detalhes públicos oficiais de `php/php-src`; usa GHSA como identidade de aviso e associa apenas CVEs explícitas no campo CVE ID. HTML pode mudar; o archive/news do php.net fica como referência de releases, não como fonte de faixas estruturadas. |
| MariaDB | [GitHub Security Advisories](https://github.com/MariaDB/server/security/advisories) e [MariaDB CVE documentation](https://mariadb.com/docs/server/security/cve) | Adapter usa advisories GHSA no repositório upstream; a documentação CVE oficial é um ledger secundário para reconciliação, não um feed machine-readable assumido. HTML pode mudar. |
| Nginx | [Security advisories](https://nginx.org/en/security_advisories.html) | Página oficial com CVEs, versões vulneráveis e corrigidas; parser HTML com fixtures e validação de regressão. |
| OpenSSL | [Vulnerability list](https://www.openssl-library.org/news/vulnerabilities/) | Adapter HTML implementado por blocos CVE; 313 entradas reais observadas. Converte `from X before Y` para início inclusivo e fim exclusivo, guarda gravidade/data do fabricante e usa ETag/Last-Modified no refresh concluído. |
| OpenSSH | [OpenSSH security](https://www.openssh.org/security.html) e [release notes](https://www.openssh.org/releasenotes.html) | Adapter HTML do ledger oficial, com parser por entradas/list-items, CVEs/datas e versões afetadas explicitamente declaradas; aceita faixas inclusivas (`to`, `through`, `between ... and ...`), limites `prior to` e versões exatas enumeradas/`only`. Preserva múltiplos escopos por entrada e não deixa uma frase negativa “not vulnerable” apagar outra afirmação vulnerável explícita. Só projeta range para CVE única. CVE e severidade ausentes não são inferidas; correções só entram quando a página declara versão corrigida. O site não fornece IDs estáveis de aviso nem feed paginado/API, pelo que a chave é derivada de data/componente/título e alterações editoriais nesses campos podem criar nova identidade. O snapshot todo é pequeno, sem contracto machine-readable, e o parser falha fechado a drift. |
| Linux Kernel | [Linux CVE mailing list](https://lore.kernel.org/linux-cve-announce/), [CVE Program](https://github.com/CVEProject/cvelistV5) e [kernel.org](https://www.kernel.org/) | O projeto documenta a mailing list como arquivo de CVEs atribuídas ao kernel, mas o endpoint não esteve acessível neste runtime (HTTP 403). Alternativa implementada: registo CVE List V5 cuja CNA é explicitamente Linux e produto é Linux; ranges git ficam em raw, sem os apresentar como versões SemVer. NVD/CPE e trackers distribuem as versões instaláveis/backports. |

Fórum, páginas HTML e documentação podem mudar sem contrato de API. Antes de ampliar cada adapter, confirmar paginação/delta, datas, política de rate limit/cache, severidade e semântica de versões; incluir fixtures públicas minimizadas e teste de replay/deduplicação. O catálogo mantém os 14 produtos; configuração não conta como cobertura validada.

## Decisões de implementação e limites da primeira tranche

- O OSV `querybatch` devolve IDs e `modified`, não os objetos de aviso completos; cada ID é obtido pelo endpoint de detalhe oficial `api.osv.dev/v1/vulns/{id}`. Os ecosistemas Ubuntu são versionados (`Ubuntu:YY.MM:LTS`), não codenames.
- O catálogo pessoal e o catálogo global são separados: os avisos/CVEs e correspondências são partilhados; favoritos, leitura, arquivo, relevância, notas e histórico ficam associados a `Identity.subject_id`.
- O NVD percorre todo o histórico por publicação em páginas limitadas e depois reconcilia alterações desde o início desse bootstrap, continuando a tarefa Core até chegar ao presente; o custo total é elevado e a conclusão não é imediata. CVE Program usa deltaLog com retenção móvel de 30 dias e reconcilia a descoberta de cobertura pelo backfill NVD.
- Os adaptadores Debian/Ubuntu publicam afirmações de tracker/pacote; DSA/DLA e USN/OpenVEX são fontes adicionais de avisos estruturados. A janela RSS USN não é arquivo histórico completo. FreeBSD base e Ports/VuXML têm fontes separadas. Os 14 produtos permanecem no catálogo desde já.
- Debian fornece um JSON de aproximadamente 99 MB. Para evitar carregar toda a árvore JSON em memória, a implementação lê pares top-level em streaming com limite total de 120 MB e limite de 16 MB por registo, e confirma batches de 200 advisories por transação. Produto distribuição e produto pacote ficam associados separadamente; as observações de CVE não duplicam o payload de origem completo.
- EPSS é uma fotografia diária por CVE já presente na store e é reconsultado por batches até 200 CVEs; não é um stream de descoberta independente. CVE Program enriquece CVEs encontradas por NVD/trackers por batches de oito e retoma por cursor.
- NVD guarda `versionStartIncluding`, `versionStartExcluding`, `versionEndIncluding` e `versionEndExcluding` sem os colapsar numa faixa ambígua; severidade, score, vetor, EPSS, exploração KEV e versões fixas são expostos ao Superadmin junto do aviso, mantendo a proveniência.
- Evidência real, limites e métricas de carga/sincronização estão em [`validation.md`](validation.md).
