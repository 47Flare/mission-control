# Domain Watcher core-loader correction (DEV)

Data: 2026-11-14 (UTC)

## Causa e correção

A wheel instalada `47flare-domain-watcher` 0.1.1 foi carregada pelo importador de fontes verificadas do Core. Esse importador confirmava bytes/RECORD e origem, mas não implementava `Loader.get_filename` nem definia `module.__file__`. Na fase `register`, Domain Watcher cria `Blueprint("domain_watcher", __name__)`; Flask 2.2.5 pede o nome do ficheiro ao loader e lança `RuntimeError: No root path can be found for the provided module 'domain_watcher.plugin'` quando o hook não fornece essa informação.

O Core passou a devolver o caminho apenas para módulos presentes no mapa verificado, revalidando RECORD e confinamento ao package root. O Domain Watcher não foi alterado. O logger privado passou a registar `attempt_id`, plugin, fase, tipo, mensagem técnica sanitizada (limitada a 240 caracteres; mascara valores identificados como segredos, emails e caminhos) e frames sem locals nem linhas de código. O estado ativo só é aplicado após a composição real.

## Testes e validação DEV

- Branch Core: `feature/atlas-ticker-settings-recovery`.
- Commits de código: `a4b620a75b5fbd2019d942ffd7f3dc6710ae0933` (loader/root path e tentativa de composição) e `20b39ce5f903bb49ace84439ce45b0841d9ab858` (mensagem de exceção sanitizada).
- Testes direcionados Core/loader/navegação/logger: 48 aprovados.
- Composição sintética com a wheel 0.1.1 instalada no CT, usando storage temporário: `enabled`, 16 rotas e tarefa de worker `domain-watcher:probe` (60s/30s). O worker helper reconheceu e reconciliou a tarefa num scheduler descartável; callback não foi executado.
- Release DEV: `atlas-domain-watcher-diag-20b39ce`, baseada em `atlas-domain-watcher-loader-a4b620a`.
- Core health HTTPS: 200. `/domain-watcher/` sem sessão: 401. Com sessão Superadmin, Plugin Manager apresenta Domain Watcher `Current=Active`, `Desired=Active`, `Applied=Active`; navegação abre a página de Domínios e Monitorização. As restantes entradas instaladas também permanecem `Active`.
- Não existem domínios nem monitores registados. A página informa que adapters/scheduler não estão operacionais. A unidade `47flare-core-plugin-worker.service` foi mantida inativa para não executar probes/notificações; não houve chamadas do worker real.

## Backup e rollback

Backup privado anterior à promoção da composição ativa:
`/opt/47flare-core-standalone/private-backups/20261114T162805Z-atlas-domain-watcher-active-pre-diagnostics`

Nove SQLite copiadas com SQLite Online Backup API e `PRAGMA integrity_check=ok`. Manifesto privado contém os SHA-256; nenhum hash operacional ou dado da base foi colocado no Git. Não houve migration.

Release anterior preservada: `/opt/47flare-core-standalone/releases/atlas-domain-watcher-loader-a4b620a/app`. Rollback: apontar o drop-in final do standalone para esse `app`, executar `systemctl daemon-reload` e reiniciar apenas `47flare-core-standalone.service`.

## GitHub

A branch ficou dois commits à frente do remoto. `git push` falhou no credential helper Windows/GitHub CLI (`NtCreateDirectoryObject ... 0xC0000022`; depois `could not read Username for 'https://github.com'`). Os commits locais estão preservados; não houve force-push nem alteração de outra branch.
