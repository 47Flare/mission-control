# MC-DEVOPS-01 — lock operacional no DEV

- Release Core: `atlas-mc-devops-lock-e1213a4`
- Código base: `fcd698e`; correção Linux do executor: `e1213a4`
- Anterior: `atlas-mc-core-admin-01-b68047f`
- CT: 47000

O lock `plugin-operations.lock` coordena composição do Core, mudanças de estado do Plugin Manager, callbacks do worker e executor de artefactos cooperante. Permanece separado do lock de liderança do scheduler. A integração foi mesclada na release Core ativa, preservando o contrato administrativo e patches host-owned anteriores.

O diretório de estado do executor é criado com modo `0700`. Um executor privilegiado pode abrir o lock já criado pelo utilizador `flarecore`; não cria um ficheiro root inacessível ao Core. O lock operacional está em modo `0600`, pertence a `flarecore` e foi testado com contenção real entre processos de ambos os utilizadores.

Validação: 23 testes focados de lock, executor e lifecycle passaram no CT 47000; teste Linux de contenção entre `flarecore` e root passou. A suite adicional de 38 testes teve três falhas de fixtures antigas que esperam catálogo vazio, template antigo e exemplo SDK ausente na composição real. A release publicou com Core e Gateway HTTPS 200, worker ativo e heartbeat `ok`; sete plugins apresentaram Desired=Applied=Ativo com um único ID de composição.

Backup SQLite consistente antes da publicação: `/opt/47flare-core-standalone/backups/mc-devops-lock-20261127T-before` (13 bases, incluindo stores dos plugins). A release anterior permanece disponível para rollback atómico do symlink `current`, seguido de restart Core/worker. Não restaurar SQLite antiga para um rollback exclusivamente de código.

Esta release não instala wheels automaticamente. O executor G62 continua laboratorial até existir adaptação standalone, aprovação de origem e autorização limitada por plugin. A sincronização GitHub e o teste Luna ficaram bloqueados pela credencial GitHub local inválida e pelos helpers Windows indisponíveis nesta sessão.
