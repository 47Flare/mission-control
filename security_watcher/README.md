# Security Watcher 0.2.17

Plugin Atlas para monitorização global de CVEs e avisos oficiais, inicialmente apenas Superadmin. O catálogo global mantém os 14 produtos aprovados: Debian, Ubuntu, Proxmox VE, FreeBSD, OPNsense, Stalwart, Apache HTTP Server, Caddy, Nginx, PHP, MariaDB, OpenSSL, OpenSSH e Linux Kernel.

## Contrato de desenvolvimento

- Base: release DEV `atlas-patricia-associations-e709a51`, commit `e709a518679ce59ce8435266862d13b469a15a15`.
- Plugin Contract v1.0 / Core API 1.1.0.
- Dados exclusivamente em `core.plugin_storage`, isolado por plugin e concedido pela allowlist do host.
- Tarefas exclusivamente pelo worker Core via `periodic_tasks`; sem scheduler próprio.
- Rotas nativas via blueprint Core, autorização e CSRF Core. Superadmin validado no backend.
- Estado pessoal indexado por `Identity.subject_id`; catálogo e mapeamentos globais.
- Fontes implementadas: CVE Program (delta log incremental e Linux CNA advisories), NVD (backfill histórico por publicação e depois delta), CISA KEV, FIRST EPSS, Debian Security Tracker e listas oficiais DSA/DLA, Ubuntu OSV, Proxmox PSA oficial, FreeBSD base Security Advisories e VuXML/Ports, Nginx e Apache HTTP Server advisories, GitHub Security Advisories oficiais de PHP, MariaDB, Caddy, OPNsense e Stalwart, e vulnerabilidades oficiais OpenSSL.
- Apache HTTP Server usa o snapshot oficial JSON CVE 4/CVE 5, com ETag/Last-Modified, fila privada retomável e reconciliação de estados não publicados/IDs removidos sem apagar o estado pessoal. Ubuntu USN usa o RSS oficial para IDs recentes e os documentos OpenVEX de Canonical para CVEs e versões fixas; a janela RSS não cobre o histórico completo. Há evidência parcial para os 14 produtos, mas nenhum estado parcial representa cobertura completa de versões ou histórico. Proxmox usa parser HTML paginado e não dispõe de severidade estruturada; VuXML conserva comparadores de Ports sem inferir correções; os limites estão documentados.

O host ainda tem de aprovar a distribuição e conceder `core.plugin_storage`. O plugin falha fechadamente sem essa porta. Nenhuma distribuição foi publicada nem ativada no DEV.

Ver [`docs/security-watcher/architecture.md`](../docs/security-watcher/architecture.md) e [`docs/security-watcher/validation.md`](../docs/security-watcher/validation.md) para cobertura efetivamente observada por produto, modelo, proveniência, limites, decisões e roadmap. Produtos no catálogo sem evidência não são apresentados como cobertos.
