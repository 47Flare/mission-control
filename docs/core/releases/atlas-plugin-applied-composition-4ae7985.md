# Atlas DEV — reconciliação do estado Applied dos plugins

## Release e estado

- Branch de correção: `fix/atlas-plugin-applied-composition`.
- Commit de código: `4ae7985888fe8b462ce5cf11cef5dad3df3f4d28` (`4ae7985`).
- Release ativa no CT 47000: `atlas-plugin-applied-composition-4ae7985`.
- Release anterior preservada: `atlas-gateway-signon-60c6a10`.
- Rollback: `/opt/47flare-core-standalone/current-rollback-atlas-plugin-applied-composition` aponta para a release anterior. O symlink `current` pode ser reposto para essa release e o serviço `47flare-core-standalone.service` reiniciado.
- Health após publicação: `https://core.47flare.com/core/health` respondeu HTTP 200.

## Causa e correção

O Plugin Manager comparava o `composition_id` persistido em `plugin_applied_state` apenas com `current_app.extensions["47flare.plugin_state.composition_id"]`. Em pedidos posteriores, essa extensão podia estar ausente ou dessincronizada, apesar de o `PluginManager` em memória pertencer à composição confirmada. Assim, o ecrã mostrava Applied desconhecido para todos os plugins, sem que isso demonstrasse que as rotas e os plugins estavam inativos.

Após a confirmação bem-sucedida da composição persistida (CAS), o Core agora associa o ID confirmado à instância do `PluginManager`. A leitura administrativa usa esse ID como fonte de confirmação quando a extensão Flask não existe. Se as duas fontes existirem e divergirem, o estado continua desconhecido (fail closed). Nenhum plugin é inferido como aplicado a partir da wheel instalada ou do estado desejado.

## Verificação operacional

Após restart, a composição confirmou um único ID e as sete linhas persistidas tinham Desired e Applied ativos, com revisão e composição correspondentes: `core2-reference`, `domain-watcher`, `maily`, `servers-manager`, `sftp-manager`, `sql-manager` e `ticker`. A página autenticada do Plugin Manager foi aberta no Chrome real e apresentou Current=Ativo, Pretendido=Ativo e Aplicado=Ativo para os sete.

O Core permaneceu saudável e o Maily 1.6.8 continuou operacional. Não foram executadas escritas no Stalwart nem alterações aos plugins, catálogo, grants ou configuração externa.

## Backup

Backup consistente da SQLite, feito pela Online Backup API imediatamente antes da promoção:

- Ficheiro privado: `/opt/47flare-core-standalone/private-backups/plugin-state-before-applied-state-4ae7985-20261118T173142Z.sqlite`.
- SHA-256: `72855d92c23ac2a1543a9c6d3fbd1042a310afbf4965791f052a9b3a9fd5bbf6`.
- `integrity_check=ok`; tamanho 36.864 bytes.

O backup permanece fora do Git. A release anterior e o apontador de rollback permanecem no host.

## Testes

- Testes locais direcionados (`test_g61_plugin_state_composition`, `test_core_plugin_state`, `test_standalone_composition`): 32 aprovados.
- Na venv oficial do CT: os dois módulos focados executaram 19 testes aprovados.
- A suite `test_standalone_composition` no runtime oficial teve três falhas ligadas ao runner/ambiente (permissão do diretório temporário e descoberta dos pacotes instalados). As mesmas três falhas ocorreram na release anterior sem a correção; não foram introduzidas por este commit.
- `compileall` e `git diff --check`: aprovados.

## Worker — estado separado

À data da publicação original, o serviço `47flare-core-plugin-worker.service` estava inativo e o heartbeat persistido estava antigo; não foi iniciado nessa intervenção. A recuperação posterior do lifecycle, em 18-11-2026, está documentada em [`atlas-plugin-worker-lifecycle-20261118.md`](atlas-plugin-worker-lifecycle-20261118.md). O estado Applied da composição web e o estado operacional do worker são verificações distintas.
