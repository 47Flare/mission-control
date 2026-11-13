# Atlas Core 2.0 Admin Completion — release DEV

- Data: 2026-11-13.
- Branch: `feature/atlas-core2-admin-completion`.
- Commit: `bbd3618283af87300d8cecf03869d08533eb7ab1`.
- Release ativa no CT 47000: `atlas-core2-admin-bbd3618`.
- URL: <https://core.47flare.com>.
- Release anterior preservada: `atlas-resource-registry-798cde5`.
- Artefacto SHA-256: `e2987b34c55ce85433c960126502621036bf611dba07db44054e86f58baeddab`.

## Alteração

O formulário de criação de cliente inicializava o idioma guardado antes de declarar o seletor do pacote. Com idioma previamente guardado, o script terminava por acesso prematuro à variável lexical; o campo de nome do pacote personalizado permanecia obrigatório mesmo quando era selecionado um pacote existente. A ordem foi corrigida, mantendo o fluxo de idioma e a alternância dos campos personalizados. Foi adicionado teste de regressão.

Não houve migration, alteração de permissões, autenticação, configuração SMTP, firewall, Caddy ou serviço fora da unidade standalone.

## Backup privado

Diretório: `/opt/47flare-core-standalone/private-backups/20261113T175435Z-atlas-core2-admin-bbd3618/`.

Foram copiadas pela SQLite Online Backup API as bases `standalone.sqlite3`, `plugin-state.sqlite`, `plugin-config.sqlite3` e `resource-registry.sqlite3`. Cada cópia passou `PRAGMA integrity_check=ok`. O manifesto privado contém os hashes SHA-256 e preserva `standalone.json`, `plugins.json`, a chave privada de configuração e o drop-in anterior. Não copiar esse manifesto para Git.

## Verificação

- Suite focalizada: 33 testes aprovados.
- Suite completa com `FLAREBO_LAB=1`: 1.100 testes aprovados, 17 ignorados.
- Compilação sintática no CT: concluída para o artefacto extraído.
- `47flare-core-standalone.service`: `active/running`, `ExecMainStatus=0`, utilizador `flarecore`; listener TCP `192.168.1.100:18770`.
- 11 linhas recentes de journal foram verificadas sem imprimir o conteúdo: zero `Traceback`, `Permission denied`, `CRITICAL` ou `ERROR`.
- HTTPS pós-restart: `/dashboard/login` 200, `/core/health` 200, página administrativa sem sessão 401.
- Sessão Superadmin real antes do restart: criação no Dashboard de uma conta/identidade sintética pendente com membership `manager`, pacote existente e serviço Core; convite desmarcado. O Dashboard e auditoria mostraram a associação. A identidade Patrícia e Valentim e Filhos não foram alteradas.
- A correção JavaScript específica e as áreas administrativas autenticadas não foram reinspecionadas no navegador após o restart.

## Limitações de validação

- O utilizador sintético permanece pendente, sem convite e sem grants; os registos QA não incluem dados pessoais e estão identificados por `Atlas Admin Audit … 20261113`.
- O formulário de permissão existe, mas não foi submetido grant de teste. É necessária confirmação do proprietário no momento da concessão de acesso.
- `core2-reference` está desativado e não há plugin de negócio ativo; não foi possível validar configuração dinâmica de plugin ou recursos operacionais associados a contas.
- Os 46 commits de `feature/atlas-core2-consolidation` não foram mesclados: a branch não contém a Fase B na sua ancestry e há colisão de schema v6 e incompatibilidade de rotas/store. Consultar `CORE2-ADMIN-COMPLETION-AUDIT.md`.

## Rollback

A release anterior e o seu drop-in permanecem preservados. Para voltar ao `atlas-resource-registry-798cde5`, como root no CT 47000:

```sh
rm /etc/systemd/system/47flare-core-standalone.service.d/zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz-atlas-core2-admin-completion.conf
systemctl daemon-reload
systemctl restart 47flare-core-standalone.service
```

Validar `systemctl show`, listener `192.168.1.100:18770`, `/dashboard/login`, `/core/health` e administração com sessão. Não restaurar nenhuma SQLite: não houve migration.
