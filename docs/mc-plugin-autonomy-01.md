# MC-PLUGIN-AUTONOMY-01 — estado da instalação DEV

Data da verificação: 2026-11-26
Plugin/branch: `servers-manager` / `feature/servers-manager`
Commit: `49166c5490c46165db9a5e176877772446ed0beb`

## Candidata validada

- Wheel 1.5.2: `47flare_servers_manager_plugin-1.5.2-py3-none-any.whl`
- SHA-256: `cfa8481c2e142366e05cdfc0be5bbccdcd5afe712c60b1f7f94df68048a2ad26`
- Testes contra o Core oficial: 44 aprovados; a instalação limpa, entry point, factory, manifesto e `pip check` também passaram.
- Rollback preservado: wheel 1.5.1 em `C:\Users\Montas\Documents\47flare\worktrees\artifacts\servers-manager-s051\47flare_servers_manager_plugin-1.5.1-py3-none-any.whl`, SHA-256 `d8237ae251a6c5c1db2bd2e37a1fa477db23cda666327cfa34d7ee15332c4ea4`.

## Verificação operacional

O procedimento `PLUGIN_INSTALL_UNINSTALL_V1.md` exige aprovação da wheel pelo host, instalação no ambiente controlado, estado no Plugin Manager e nova composição. O contrato de lifecycle G62 consultado declara expressamente que o executor demonstrado é laboratorial, não um instalador operacional.

No CT47000, `systemctl list-jobs` não mostrou jobs de systemd. Contudo, `47flare-core-plugin-worker.service` estava ativo, executado como `flarecore`, e detinha um `FLOCK WRITE` em `/opt/47flare-core-standalone/instance/plugin-scheduler.lock`. O lock continuou detido após 30 segundos. A documentação consultada não atribui a esse lock o papel de lock por operação de instalação; por isso não foi reutilizado, removido nem contornado. Também não é possível concluir a partir de jobs de systemd que a fila do worker esteja vazia.

O estado de health observado foi HTTP 200. As rotas do Plugin Manager e `/servers-manager` devolveram 401 sem sessão; não foi possível confirmar a versão atualmente instalada nem consultar o journal de operações através do contrato autenticado. O último estado confirmado no histórico desta tarefa é a versão 1.5.1. Não se confirmou novamente o release ativo do Core depois de obter um lock, porque nenhum lock de instalação pôde ser adquirido.

## Resultado e segurança

Instalação não iniciada. Nenhuma SQLite operacional, catálogo privado, symlink `current`, serviço ou inventário foi alterado. Não foi criado backup operacional, porque não houve operação de escrita. As wheels 1.5.2 e 1.5.1 permanecem disponíveis para instalação/rollback.

## Autorização mínima pendente

Para retomar sem improvisar, o host tem de disponibilizar:

1. Um lock de instalação documentado e partilhado (ou a semântica autorizada de um lock existente) e uma forma de verificar o estado da fila/instalação ativa. O lock de worker atualmente detido não pode ser tratado como lock do agente sem essa semântica.
2. O fluxo host-owned operacional para aprovar/stagear a wheel exata acima e submeter `update` do plugin `servers-manager`, preservando a origem e versão anterior. A superfície G62 documentada não está aprovada como executor operacional.
3. Acesso Superadmin autenticado ao estado/lifecycle no Plugin Manager e ao resultado da composição. O executor aprovado deve possuir apenas as capacidades host necessárias para instalar o artefacto aprovado e solicitar uma nova composição; não é necessária uma sessão root no processo Web nem alteração do Core.
4. A janela/coordenação que permita confirmar a release Core após adquirir o lock e executar apenas a ação prevista para o plugin, sem substituir `current` nem reiniciar enquanto o lock estiver ocupado.

Após o host expor esses controlos, a atualização pode usar a wheel candidata e reverter para 1.5.1 sem migração de schema.
