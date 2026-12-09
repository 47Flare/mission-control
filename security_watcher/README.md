# Security Watcher

Plugin Atlas para monitorização global de CVEs e avisos oficiais, inicialmente apenas Superadmin. O catálogo global mantém os 14 produtos aprovados: Debian, Ubuntu, Proxmox VE, FreeBSD, OPNsense, Stalwart, Apache HTTP Server, Caddy, Nginx, PHP, MariaDB, OpenSSL, OpenSSH e Linux Kernel.

## Contrato de desenvolvimento

- Base: release DEV `atlas-patricia-associations-e709a51`, commit `e709a518679ce59ce8435266862d13b469a15a15`.
- Plugin Contract v1.0 / Core API 1.1.0.
- Dados exclusivamente em `core.plugin_storage`, isolado por plugin e concedido pela allowlist do host.
- Tarefas exclusivamente pelo worker Core via `periodic_tasks`; sem scheduler próprio.
- Rotas nativas via blueprint Core, autorização e CSRF Core. Superadmin validado no backend.
- Estado pessoal indexado por `Identity.subject_id`; catálogo e mapeamentos globais.
- Fontes nesta tranche: CVE Program, NVD, CISA KEV, FIRST EPSS, Debian Security Tracker e Ubuntu OSV.

O host ainda tem de aprovar a distribuição e conceder `core.plugin_storage`. O plugin falha fechadamente sem essa porta. Nenhuma distribuição foi publicada nem ativada no DEV.

Ver [`docs/security-watcher/architecture.md`](../docs/security-watcher/architecture.md) para modelo, proveniência, limites, decisões e roadmap.
