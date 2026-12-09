# Security Watcher — validação do desenvolvimento local

Data de execução: 9 de dezembro de 2026. A validação foi executada a partir da worktree do plugin contra feeds públicos e bases SQLite descartáveis. Não houve ligação à store do Core, ao node1 ou a inventário de infraestrutura.

## Fontes públicas

| Fonte | Verificação real | Resultado observado |
|---|---|---|
| CVE Program | Pedido v5 individual de um CVE devolvido pelo NVD | ID igual ao pedido, 1 afirmação `affected`, `datePublished` e `dateUpdated` presentes |
| NVD | API 2.0, página inicial de janela de 120 dias, tamanho 2.000 | 2.000 CVEs únicas de 117.822; 2.000/2.000 com publicação e modificação; 706 observações CVSS, scores 0–10; 320 entradas CPE com limites de versão |
| CISA KEV | Snapshot JSON integral | 1.815 entradas validadas e identificadores CVE normalizados |
| FIRST EPSS | Batch de 160 CVEs de amostra | 159 valores encontrados, todos datados; scores amostrados 0,00306–0,78801 |
| Debian Security Tracker | Snapshot JSON integral via streaming | 98.827.196 bytes, 4.270 packages top-level, 9 packages configurados correspondidos, 24.716 CVE/pacote, 24.654 CVEs únicas; 96.065 assertions resolvidas com versão fixa |
| Ubuntu OSV | Duas queries Ubuntu 24.04 e detalhe oficial do primeiro ID | 119 referências; detalhe identificado corretamente, um alias CVE e seis claims `affected` |
| CVE List v5 deltaLog | GET real do JSON oficial `cves/deltaLog.json`, iteração streaming de todos os lotes/IDs | 85.977 IDs de alteração percorridos; watermark mais recente `2026-12-09T14:07:07.981Z`; 26.166.590 bytes, 2,31 s de parede no ensaio Windows local. A sincronização filtra para CVEs já descobertas pelo NVD/trackers e as coloca numa fila privada persistente, para não criar associação de produto baseada apenas em conteúdo CVE nem sobrecarregar o endpoint individual. |
| NVD histórico | CVE API 2.0 com query pública por `pubStartDate/pubEndDate`, janela 1999-01-01 a 1999-04-30, página de cinco | 331 resultados reportados; cinco IDs amostrados começavam em CVE-1999; 0,62 s. Confirma que a consulta histórica usa data de publicação e que o endpoint limita cada janela a 120 dias. O backfill total continua em execução futura pelo worker, com checkpoints persistidos; não foi descarregado/importado todo o catálogo histórico neste ensaio local. |
| FreeBSD base | Índice oficial e primeiro advisory `.asc` | 760 advisories extraídos do índice; primeiro detalhe real `FreeBSD-SA-26:104.proc` parseado com CVE-2026-127763, seis branches corrigidas e versões fixas específicas. Importação real dos primeiros oito: 258.119 bytes de rede incluindo índice/detalhes, 2,7 s parede, 0,38 s CPU, pico 39,2 MB, SQLite 442.368 bytes. A mensagem PGP é conservada integralmente; a assinatura não é verificada criptograficamente pelo plugin. Não cobre VuXML/Ports. |
| Nginx | Índice oficial HTML do fabricante | 78 CVE advisories extraídos; amostra inicial CVE-2026-132779 validou faixa vulnerável 1.21.4–1.31.9 e versões corrigidas 1.31.10+/1.30.8+. Importação real dos primeiros oito: 27.119 bytes, 0,44 s parede, 0,16 s CPU, pico 33,4 MB, SQLite 225.280 bytes. A página não fornece data nem severidade; não são inferidas. |
| Apache HTTP Server | Ledger oficial 2.4 | 183 CVE advisories extraídos; CVE-2026-119618 identificado como critical pelo fabricante, afetado 2.4.55–2.4.70 e corrigido em 2.4.71. Importação real dos primeiros oito: 237.665 bytes, 0,34 s parede, 0,22 s CPU, pico 34,1 MB, SQLite 270.336 bytes. Classificação textual não é convertida em CVSS; data de reporte não é tratada como divulgação. |
| Caddy | GitHub Security Advisories, repositório oficial | Listagem real com 9 registos na página e continuação para página 2; 8 detalhes importados, com data, severidade e versions reproduzidos do detalhe do fabricante. 1.365.056 bytes, 8,21 s parede, 0,47 s CPU, pico 39,1 MB (processo cumulativo), SQLite 475.136 bytes. O primeiro GHSA não declara CVE; ficou ligado ao produto via ponte aviso-produto. |
| OPNsense | GitHub Security Advisories, repositório oficial | Listagem real com 9 registos e continuação; 8 detalhes importados. O primeiro GHSA não declara CVE: data `2026-12-08T12:08:00Z`, classificação `moderate`, afetado `<= 26.7.10`, fix `26.7.11`. Também foi validado `GHSA-fq94-cxvc-9r7w` → `CVE-2026-57154`, fixes `26.1.11` e `26.4.1p1`. 1.359.905 bytes, 7,54 s parede, 0,45 s CPU, pico 41,9 MB cumulativo, SQLite 507.904 bytes. |
| Stalwart | GitHub Security Advisories, repositório oficial | 8 registos e detalhe real importados; primeiro GHSA `high`, data `2026-12-03T21:14:54Z`, afetado `<= 1.2.2`, fix `1.2.3`. 1.343.366 bytes, 7,78 s parede, 0,45 s CPU, pico 42,3 MB cumulativo, SQLite 483.328 bytes. |
| OpenSSL | Vulnerabilities oficial | 313 CVEs extraídas do ledger. CVE-2026-120665 publicou `2026-12-01`, severity `moderate`, ranges `from 4.1.0 before 4.1.1` e `from 4.0.0 before 4.0.4` preservados como fim exclusivo. Primeiros 40 importados: 820.237 bytes, 1,09 s parede, 0,39 s CPU, pico 37,7 MB, SQLite 442.368 bytes. A verificação condicional seguinte recebeu 304 e zero bytes de corpo. |
| PHP | GitHub Security Advisories oficial (`php/php-src`) | A primeira página real tinha 10 GHSAs e continuação; o detalhe `GHSA-2FJV-P558-G82M` identificou `CVE-2026-129182`, data `2026-11-19T14:06:04Z`, severidade `critical`, faixa `>= 8.5.0, < 8.5.13` e fix explícito `8.5.13`. O detalhe `GHSA-JM4M-QFQX-967M` não tinha fix estruturado e não gerou versão corrigida inferida. Três ticks reais importaram 8+2+8 avisos; 3.357.259 bytes, 12,56 s, 1,12 s CPU, pico RSS 44.388.352 bytes e SQLite 585.728 bytes após os 18 avisos. Amostra parcial: catálogo completo ainda requer ciclos subsequentes. |
| MariaDB | GitHub Security Advisories oficial (`MariaDB/server`) | Primeira página real: 10 GHSAs, com página seguinte. `GHSA-M5GF-432R-G5JW` → `CVE-2026-107814`, published `2026-09-21T17:34:15Z`, high; seis linhas fix explícitas para branches 10.6/10.11/11.4/11.8/12.3/13.0 (exemplos `10.6.28`, `10.11.19`), sem converter a faixa literal em alegações inferidas. `GHSA-CP3H-JJXP-9PVR` não contém CVE e permanece associado diretamente ao produto. Três ticks importaram 8+2+8; 3.021.809 bytes, 16,46 s, 1,28 s CPU, pico RSS 43.720.704 bytes e SQLite 380.928 bytes para 18 avisos. Amostra parcial; catálogo completo continua pendente. |
| Linux Kernel | CVE List V5, registo publicado pela CNA Linux | O registo real `CVE-2026-139281` tinha provider `Linux`, produto/vendor `Linux`, título netfilter e faixas `versionType=git`. A sincronização de produto associou o aviso `CVE-2026-139281` a Linux Kernel em 0,372 s (0,047 s CPU), 15.002 bytes, pico RSS 35.340.288 bytes e SQLite 221.184 bytes no scratch DB. Hashes/ranges Git permanecem no raw e não são convertidos em versões corrigidas; o NVD e trackers de distro fornecem claims de pacote instalável. |

O NVD correspondeu exatamente a 8 dos 14 produtos na primeira página: FreeBSD 138, Debian 79, Apache HTTP Server 10, PHP 79, OpenSSH 2, Linux Kernel 274, OpenSSL 72 e Ubuntu 112. Os outros seis produtos não apareceram nessa página amostrada. Isto não prova falta total de dados: a primeira página é uma janela temporal e não representa backfill completo. Debian correspondeu a `apache2`, `caddy`, `linux`, `mariadb`, `nginx`, `openssh`, `openssl`, `php8.2` e `php8.4`; os produtos de distribuição Debian e Ubuntu também recebem cada claim dos respetivos pacotes.

## Cobertura efetivamente observada por produto

“Parcial validada” significa que houve registo público real numa fonte e associação explícita exercitada; não significa cobertura completa de versões, releases, período histórico ou todas as fontes do fabricante.

| Produto | Estado observado | Evidência / limite |
|---|---|---|
| Debian | Parcial validada | Tracker oficial, 9 nomes de pacote exatos no snapshot e claims de releases/fix. DSA/DLA separados continuam pendentes. |
| Ubuntu | Parcial validada | OSV oficial, queries Ubuntu 24.04 e claims por pacote/release; ainda falta importar/medir todo o catálogo de notices por todos os releases. |
| Proxmox VE | Parcial validada | As seis páginas HTML oficiais devolveram 110 PSA; 96 foram associadas por nomes de pacote PVE allowlisted ou por build PVE explícita, como `rrdcached +pve5`. Foram parseadas 110 datas, CVEs explícitas e 68 pares de pacote/fix estruturados. A associação continua conservadora: avisos PBS/PDM/PMG sem pacote/build PVE ficam no catálogo global sem ligação a Proxmox VE; avisos com várias CVEs não recebem uma relação inventada de pacote/CVE. Sem severidade estruturada ou RSS/API. |
| FreeBSD | Parcial validada — base | 760 advisories no índice oficial; parser real validou PSA, CVE, versões corrigidas e branches. VuXML/Ports continua pendente e é outro domínio de produto. A assinatura PGP é preservada, não verificada pelo adapter. |
| OPNsense | Parcial validada | 8 GHSA reais importados da página oficial, ligados ao produto inclusive sem CVE; ratings/data e versions preservados. Falta backfill histórico e reconciliação de releases. |
| Stalwart | Parcial validada | Oito advisories GitHub reais importados e ligados ao produto; falta backfill histórico e cobertura integral de versões. |
| Apache HTTP Server | Parcial validada | NVD CPE, Debian `apache2` e ledger oficial; primeiros oito avisos associados com severity textual e faixas/fixes explícitos. Backfill do ledger e reconciliação de módulos ficam pendentes. |
| Caddy | Parcial validada | Debian `caddy` e oito advisories GitHub reais associados ao produto; falta percorrer o catálogo completo e todas as versões. |
| Nginx | Parcial validada | NVD CPE, Debian `nginx` e índice oficial do fabricante; oito advisories reais importados com faixa vulnerável/corrigida. Ainda não cobre a história completa nem valida todos os ramos suportados. |
| PHP | Parcial validada | NVD CPE, Debian `php8.2`/`php8.4` e GHSA upstream real associados ao produto; falta percorrer o catálogo e reconciliar faixas/branches suportadas. |
| MariaDB | Parcial validada | Debian `mariadb`/`mariadb-10.11` e GHSAs oficiais upstream associados, com fix claims reais por branch. Falta percorrer o catálogo completo e reconciliar releases suportadas. |
| OpenSSL | Parcial validada | NVD CPE, Debian `openssl` e 313 CVEs do ledger oficial; primeiros 40 importados com range inclusivo/exclusivo, data e gravidade textual. Backfill total ainda pendente. |
| OpenSSH | Parcial validada | NVD CPE e Debian `openssh`. A página pública de advisories GitHub upstream não publica GHSA; release notes não oferecem claims estruturadas com cobertura uniforme. Melhor alternativa atual são CVEs canónicas/NVD e versões corrigidas Debian/Ubuntu por pacote; não se inventam correções upstream a partir de texto de changelog. |
| Linux Kernel | Parcial validada | NVD CPE, Debian/Ubuntu `linux` e registo real CVE-2026-139281 emitido por CNA Linux associado ao produto. O source guarda ranges git no detalhe bruto e não os projeta como versão corrigida SemVer; advisories kernel.org mailing list e correção instalável por distribuição continuam limitações separadas. |

Assim, há evidência parcial para os 14 produtos (FreeBSD base separado dos Ports). Nenhum destes estados equivale a cobertura completa de releases, pacotes, versões ou histórico.

Não houve CVE KEV no prefixo dos primeiros 160 IDs NVD observados; por isso, o teste KEV foi feito validando o catálogo independente e joins sintéticos na store, não tratando a amostra cronológica como taxa de cobertura. A consulta Debian subsequente com `If-Modified-Since` igual ao `Last-Modified` devolveu HTTP 304 e zero bytes de corpo.

## Qualidade dos campos e relações

- Identidade da CVE é canónica e distinta do aviso; avisos e CVEs têm relação N:M. IDs internos de aviso não mudam quando chega uma CVE tardia. Testes verificam que favoritos, notas e histórico sobrevivem à nova ligação.
- Deduplicação é idempotente por chave externa, hash da observação e chaves únicas. Repetir uma batch Debian não duplica avisos, CVEs ou claims e não apaga estados pessoais; erro a meio da batch faz rollback integral.
- Datas de publicação, modificação, divulgação e importação permanecem separadas. A amostra real NVD trouxe ambas as datas em 2.000/2.000 registos; CVE Program também trouxe ambas na amostra pedida.
- NVD guarda score CVSS, severidade base, vetor e versão. EPSS guarda score, percentil, data e versão. CISA KEV é mantido como sinal separado de severidade e EPSS. As observações podem coexistir sem sobrescrever provenance.
- Claims de versão mantêm limites inclusivos/exclusivos explícitos. Debian guarda release, estado e versão corrigida do tracker, incluindo backports sem inventar intervalos upstream. Ubuntu OSV mantém pacote/ecossistema/release na chave de unicidade. GitHub mantém intervalos comparadores como texto literal; apenas versões declaradas em `Patched versions` viram fix. O Nginx não atribui branch quando uma faixa atravessa `1.9` a `1.31`.
- Claims vendor permanecem em histórico append-only. A projeção operacional escolhe a claim mais recente por origem/chave e uma claim omitida gera tombstone; testes old→corrected→withdrawn→reintroduced confirmam que a UI não apresenta o fix antigo como atual.
- `advisory_products` liga diretamente o advisory ao produto quando a fonte oficial não publica CVE; essa relação não inventa CVE e aparece no cartão Superadmin.
- A UI/API agora devolve CVSS/severidade, EPSS/percentil/data, flag KEV e versões fixas/limites finais por aviso. A saída é escapada no cliente.

## Recursos — ensaios sintéticos descartáveis

| Operação | Parede | CPU | Memória | Store/rede |
|---|---:|---:|---:|---:|
| Import inicial Debian, 24.716 avisos | 20,291 s | 15,938 s | working set 28,9 → 36,9 MB; pico 39,4 MB | snapshot 98,83 MB; SQLite 225.435.648 bytes; WAL 0 |
| Leitura/parse Debian sem store | 9,234 s | 5,781 s | working set 24,3 → 34,5 MB; pico 34,7 MB | 98.827.196 bytes recebidos |
| Import inicial NVD, uma página | 21,630 s | 12,453 s | working set 29,1 → 41,9 MB; pico 64,2 MB | 2.000 registos; SQLite 6.303.744 bytes; resposta HTTP 80.195 bytes no probe da página |
| Debian sem alterações | <1 s | não medido separadamente | não medido separadamente | HTTP 304; 0 bytes de corpo |
| Import inicial FreeBSD base (8 advisories) | 2,62 s | 0,27 s | pico 39,2 MB (processo cumulativo) | 258.119 bytes; SQLite 454.656 bytes |
| Import inicial Nginx (8 advisories) | 0,54 s | 0,16 s | pico 39,9 MB (processo cumulativo) | 27.119 bytes; SQLite 237.568 bytes |
| Import inicial Apache HTTP Server (8 advisories) | 0,35 s | 0,19 s | pico 41,3 MB (processo cumulativo) | 237.665 bytes; SQLite 282.624 bytes |
| Import inicial GitHub Caddy/OPNsense/Stalwart (8 cada, em stores descartáveis) | 8,21 / 7,54 / 7,78 s | 0,47 / 0,45 / 0,45 s | pico sequencial 39,1 / 41,9 / 42,3 MB | rede 1.365.056 / 1.359.905 / 1.343.366 bytes; SQLite 475.136 / 507.904 / 483.328 bytes |

CPU/memória são medições do processo Python local Windows e armazenamento é SQLite temporário. Medições das seis fontes pequenas foram recolhidas sequencialmente num processo; os valores de pico são cumulativos. Cada importação usou uma store SQLite isolada. NVD e Debian foram executados como operações individuais, não simultaneamente. As 117.822 entradas NVD são paginadas em chamadas do worker; a extrapolação linear de armazenamento seria enganadora devido a compressão/proveniência/indexes e à sobreposição de CVEs por fonte.

## Recuperação e testes de regressão

- HTTP 429 conserva cursor e estado; o worker aplica cooldown de 15 minutos e a nova tentativa sintética recupera com sucesso.
- Interrupção na segunda gravação de uma página NVD deixa cursor sem avanço; replay da mesma página mantém duas observações, sem duplicação.
- Paginação NVD retoma no `startIndex` seguinte no tick subsequente.
- Pedidos manuais permanecem duráveis enquanto existirem janelas/páginas do backfill NVD, lotes EPSS/CVE Program/Ubuntu ou IDs na fila delta por processar; só limpam o estado `force_requested_at` na conclusão.
- Respostas 404 individuais do CVE Program avançam o checkpoint para não repetir indefinidamente IDs inexistentes; falhas de transporte continuam sem avanço.
- O snapshot KEV usa offset por `catalogVersion` quando ultrapassa 10.000 registos; alteração de versão reinicia a leitura e substitui o checkpoint.
- Debian faz commit de batches de 200; uma falha transacional reverte a batch inteira e a repetição do snapshot é idempotente.
- Parser streaming rejeita limite excedido, UTF-8/JSON truncado e conteúdo não JSON final; pedidos limitam hosts a HTTPS allowlisted, redirects, bytes e timeout. O transporte configura `ProxyHandler({})` explicitamente, evitando que `HTTP_PROXY`/`HTTPS_PROXY` do ambiente alterem o destino da ligação; um teste de regressão confirma o comportamento.
- O deltaLog oficial é lido e parseado em streaming; teste sintético cobre espaços entre objetos, watermark, deduplicação de fila e retomada. O worker consome no máximo oito detalhes CVE por invocação. O deltaLog retém aproximadamente 30 dias, portanto um intervalo maior é reconciliado pela descoberta NVD, não por retenção infinita assumida.
- Teste de retry foi injetado ao nível do HTTP 429; ainda falta um ensaio operacional sob o worker Linux efetivamente ativo no DEV.

## Execução local

Em 9 de dezembro de 2026, a validação Proxmox percorreu seis páginas públicas, 110 avisos em 17 ticks Core sintéticos e uma segunda sincronização completa. A importação inicial recebeu 4.350.367 bytes, 10,851 s de parede, 3,000 s CPU e ocupou 475.136 bytes SQLite. A sincronização subsequente repetiu seis páginas em 17 ticks, recebeu os mesmos 4.350.367 bytes, demorou 10,434 s e 2,703 s CPU, sem aumentar o tamanho da store. O processo de validação total usou 10.215.101 bytes incluindo sondas iniciais; o pico RSS medido foi 45.629.440 bytes. Não são medições Linux/DEV. Os testes de regressão do adapter cobrem paginação, parsing, filtro PBS/PDM/PMG, PSA revisto, claims, atribuição conservadora de CVEs e recuperação 429. A versão 0.2.6 passou 99 testes (um POSIX skip no Windows), compilação Python, `node --check` e `git diff --check`. Wheel construída do archive do commit `8c6a41f0808c5cefcba5924dee9cfd0fd67f6ac6`, SHA-256 `7a8ef6f6711c6a107908197788deb8d953ab200d814f7c7a2649f450e2f1ba14`, verificada por `plugin-dev.ps1 verify`. A aprovação host-owned e o teste de tarefa periódica real no DEV continuam pendentes de DevOps. O Core health endpoint não é health individual do plugin.

## Roadmap e cobertura

A versão 0.2.6 acrescenta Proxmox PSA oficial por HTML paginado; a revisão do PSA remove ligações atuais incorretas e tombstoneia claims de versão antigas sem apagar o histórico. A 0.2.5 restringiu o scan histórico Linux CNA a CVEs com mapeamento Linux explícito do NVD. A 0.2.4 acrescentou ingestão seletiva de avisos CNA Linux e documentou a ausência de GHSA/claims estruturadas OpenSSH upstream; não inferimos versões. O backfill NVD completo e os 313 CVEs OpenSSL ainda requerem ciclos sucessivos do worker. Permanecem milestones: OpenSSH upstream estruturado se passar a existir; DSA/DLA/USN dedicados; VuXML/Ports; ampliar e reconciliar catálogo histórico; ensaios de carga/recovery em Linux; validar operação UI/persistência/worker/logs/health no DEV após aprovação host-owned; fechar freshness e métricas de precisão/cobertura por produto.

Referências: [CVE List V5](https://github.com/CVEProject/cvelistV5), [NVD API](https://nvd.nist.gov/developers/vulnerabilities), [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), [FIRST EPSS](https://api.first.org/epss/), [Debian Security Tracker](https://security-tracker.debian.org/tracker/), [Ubuntu OSV guidance](https://documentation.ubuntu.com/security/security-updates/osv/).
