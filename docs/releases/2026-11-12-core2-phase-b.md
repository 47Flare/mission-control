# Registo de entrega — Core 2.0 Fase B (candidata DEV)

- Data: 2026-11-12.
- Commit de origem da candidata: `6d8b241587955c4381a28bcdca344e67cd032d42`.
- Branch: `feature/atlas-core2-phase-b`.
- Release proposta: `atlas-core2-phase-b-6d8b241` (não instalada).
- Release anterior: a interface observada no Chrome autenticado continua na Fase A; o identificador ativo não foi lido no host.
- Dados preservados: não houve escrita no DEV nem alteração de SQLite nesta tentativa.
- Backup operacional e hash: não criados, porque não foi possível aceder ao CT 47000 para confirmar serviço/configuração e caminho da SQLite.
- Migration: schema 5 → 6 não aplicada.
- Motivo: os documentos de operação desta worktree não fornecem um canal autorizado para CT 47000; o único atalho SSH descrito aponta para node1 e não foi utilizado. A validação via Chrome confirmou apenas que o Core público responde e que ainda serve as páginas Fase A.
- GitHub: branch não sincronizada. `git ls-remote origin refs/heads/feature/atlas-core2-phase-b` falhou no credential helper `gh auth git-credential get`, com `NtCreateDirectoryObject ... 0xC0000022`; nenhuma credencial foi impressa e não houve tentativa de force-push.
- Funcionalidades já operacionais antes desta candidata: páginas Core da Fase A, autenticação Superadmin e gestão administrativa existente, conforme sessão Chrome autenticada. As páginas Fase B foram validadas apenas em SQLite sintética.
- Procedimento de reversão: não aplicável ainda; como não houve publicação, o DEV permanece na release anterior. Para um rollout futuro, seguir o procedimento de backup, migration e rollback em [CORE2-PHASE-B.md](../core/CORE2-PHASE-B.md), criando primeiro backups consistentes privados e os respetivos SHA-256.
