# Security Watcher — validação da primeira tranche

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

O NVD correspondeu exatamente a 8 dos 14 produtos na primeira página: FreeBSD 138, Debian 79, Apache HTTP Server 10, PHP 79, OpenSSH 2, Linux Kernel 274, OpenSSL 72 e Ubuntu 112. Os outros seis produtos não apareceram nessa página amostrada. Isto não prova falta total de dados: a primeira página é uma janela temporal e não representa backfill completo. Debian correspondeu a `apache2`, `caddy`, `linux`, `mariadb`, `nginx`, `openssh`, `openssl`, `php8.2` e `php8.4`; os produtos de distribuição Debian e Ubuntu também recebem cada claim dos respetivos pacotes.

Não houve CVE KEV no prefixo dos primeiros 160 IDs NVD observados; por isso, o teste KEV foi feito validando o catálogo independente e joins sintéticos na store, não tratando a amostra cronológica como taxa de cobertura. A consulta Debian subsequente com `If-Modified-Since` igual ao `Last-Modified` devolveu HTTP 304 e zero bytes de corpo.

## Qualidade dos campos e relações

- Identidade da CVE é canónica e distinta do aviso; avisos e CVEs têm relação N:M. IDs internos de aviso não mudam quando chega uma CVE tardia. Testes verificam que favoritos, notas e histórico sobrevivem à nova ligação.
- Deduplicação é idempotente por chave externa, hash da observação e chaves únicas. Repetir uma batch Debian não duplica avisos, CVEs ou claims e não apaga estados pessoais; erro a meio da batch faz rollback integral.
- Datas de publicação, modificação, divulgação e importação permanecem separadas. A amostra real NVD trouxe ambas as datas em 2.000/2.000 registos; CVE Program também trouxe ambas na amostra pedida.
- NVD guarda score CVSS, severidade base, vetor e versão. EPSS guarda score, percentil, data e versão. CISA KEV é mantido como sinal separado de severidade e EPSS. As observações podem coexistir sem sobrescrever provenance.
- Claims de versão mantêm limites inclusivos/exclusivos explícitos. Debian guarda release, estado e versão corrigida do tracker, incluindo backports sem inventar intervalos upstream. Ubuntu OSV mantém pacote/ecossistema/release na chave de unicidade.
- A UI/API agora devolve CVSS/severidade, EPSS/percentil/data, flag KEV e versões fixas/limites finais por aviso. A saída é escapada no cliente.

## Recursos — ensaios sintéticos descartáveis

| Operação | Parede | CPU | Memória | Store/rede |
|---|---:|---:|---:|---:|
| Import inicial Debian, 24.716 avisos | 20,291 s | 15,938 s | working set 28,9 → 36,9 MB; pico 39,4 MB | snapshot 98,83 MB; SQLite 225.435.648 bytes; WAL 0 |
| Leitura/parse Debian sem store | 9,234 s | 5,781 s | working set 24,3 → 34,5 MB; pico 34,7 MB | 98.827.196 bytes recebidos |
| Import inicial NVD, uma página | 21,630 s | 12,453 s | working set 29,1 → 41,9 MB; pico 64,2 MB | 2.000 registos; SQLite 6.303.744 bytes; resposta HTTP 80.195 bytes no probe da página |
| Debian sem alterações | <1 s | não medido separadamente | não medido separadamente | HTTP 304; 0 bytes de corpo |

CPU/memória são medições do processo Python local Windows e armazenamento é SQLite temporário. NVD e Debian foram executados como operações individuais, não simultaneamente. As 117.822 entradas NVD são paginadas em chamadas do worker; a extrapolação linear de armazenamento seria enganadora devido a compressão/proveniência/indexes e à sobreposição de CVEs por fonte.

## Recuperação e testes de regressão

- HTTP 429 conserva cursor e estado; o worker aplica cooldown de 15 minutos e a nova tentativa sintética recupera com sucesso.
- Interrupção na segunda gravação de uma página NVD deixa cursor sem avanço; replay da mesma página mantém duas observações, sem duplicação.
- Paginação NVD retoma no `startIndex` seguinte no tick subsequente.
- Pedidos manuais permanecem duráveis enquanto existirem páginas NVD ou lotes EPSS/CVE Program/Ubuntu por processar; só limpam o estado `force_requested_at` na conclusão.
- Respostas 404 individuais do CVE Program avançam o checkpoint para não repetir indefinidamente IDs inexistentes; falhas de transporte continuam sem avanço.
- O snapshot KEV usa offset por `catalogVersion` quando ultrapassa 10.000 registos; alteração de versão reinicia a leitura e substitui o checkpoint.
- Debian faz commit de batches de 200; uma falha transacional reverte a batch inteira e a repetição do snapshot é idempotente.
- Parser streaming rejeita limite excedido, UTF-8/JSON truncado e conteúdo não JSON final; pedidos limitam hosts a HTTPS allowlisted, redirects, bytes e timeout. O transporte configura `ProxyHandler({})` explicitamente, evitando que `HTTP_PROXY`/`HTTPS_PROXY` do ambiente alterem o destino da ligação; um teste de regressão confirma o comportamento.
- Teste de retry foi injetado ao nível do HTTP 429; ainda falta um ensaio operacional sob o worker Linux efetivamente ativo no DEV.

## Execução local

Em 9 de dezembro de 2026 passaram 40 testes Security Watcher após regressões de recuperação (plugin, repositório e orquestração), 18 testes Core (worker, scheduler e storage) e `node --check` para a UI. Um teste de symlink de storage foi ignorado por diferença de permissões no Windows. A composição sintética Core adicional confirma blueprint, Superadmin backend, CSRF, store scoped e registo da tarefa declarada. A aprovação host-owned e o teste de tarefa periódica real no DEV continuam pendentes de DevOps. O Core health endpoint não é health individual do plugin.

## Roadmap e cobertura

Os seis adaptadores validados cobrem feeds de CVE, score/risk e trackers Debian/Ubuntu, não todos os avisos oficiais dos 14 produtos. Permanecem milestones: ingestão delta bulk do CVE Program e backfill NVD histórico; avisos estruturados DSA/DLA e USN; adaptadores/produtos Proxmox VE, FreeBSD, OPNsense, Stalwart, Apache, Caddy, Nginx, PHP, MariaDB, OpenSSL, OpenSSH e kernel quando as fontes oficiais forem confirmadas; validação operacional UI/persistência/worker/logs/health no DEV; cobertura, freshness e falsos positivos medidos por produto.

Referências: [CVE List V5](https://github.com/CVEProject/cvelistV5), [NVD API](https://nvd.nist.gov/developers/vulnerabilities), [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), [FIRST EPSS](https://api.first.org/epss/), [Debian Security Tracker](https://security-tracker.debian.org/tracker/), [Ubuntu OSV guidance](https://documentation.ubuntu.com/security/security-updates/osv/).
