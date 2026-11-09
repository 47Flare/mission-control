# G49 — Checkpoint inicial de decomposição

## Identidade e estado

- Branch: `integration/g49-continuum`.
- Worktree: `C:\Users\Montas\Documents\47flare\worktrees\integration-bo-g49-inter`.
- Base G48 preservada: `3ef09db72bc3d8255c83a051ff1b9d51a9bed243`.
- Commit local do checkpoint documental: `38fe3d56adb3444b4d2063d8ecdeb55b7fe7b70f`.
- Estado deste checkpoint: inventário, baseline e delegações; as implementações especializadas continuam em curso. **Não é uma candidata G49 congelada nem um parecer de modularização concluída.**

## Evidência de auditoria e baseline

Seth auditou a G48 em worktree separada, exclusivamente em leitura. Confirmou SHA/branch, worktree limpa e 30/30 entradas manifestadas com blob Git e SHA-256 corretos. Reexecutou `dev/test.ps1`: 750 testes, 733 aprovados, 17 ignorados, zero falhas/erros. Parecer: **GO condicionado para desenvolvimento local/sintético; NO-GO para paridade integral, substituição da composição anterior ou declarar OAuth operacional corrigido.** Findings: callback legado usa state por sessão sem consumo atómico server-side; a paridade mantém lacunas e casos sem conteúdo verificado; 17 testes continuam ignorados (10 Linux Filer e 7 Email legacy). Seth não reportou bypass adicional nos guards de monitoring/quick action que reviu.

Na worktree G49, a baseline `dev/test.ps1` foi executada com CPython 3.12.14 e dependências da wheelhouse Windows local, em venv própria e modo offline. Resultado: **750 executados; 733 aprovados; 17 ignorados; 0 falhas/erros.** Não houve acesso a serviços, Google, CTs ou dados reais. O alias `python` do Windows falhou ao iniciar; foi usado o runtime CPython indicado nas instruções locais. Não se instalaram dependências pela Internet.

## Inventário arquitetural

`docs/architecture/LEGACY_DECOMPOSITION.md` regista o grafo de composição e as classes de Core, handlers legacy, adapters temporários, plugins e dependências operacionais. `MODULAR_TARGET.md` define fronteiras e invariantes; `MIGRATION_PROGRESS.md` regista estado e provas pendentes.

Observações confirmadas no código: `core/dashboard.py` compõe via Core/Plugin Manager, mas a variante `include_legacy_dashboard` chama `mount_legacy_dashboard`; `legacy_dashboard_composition.py` declara 12 interfaces administrativas, políticas por método, dependências e inicializadores, e encaminha vários blueprints legacy pelo manager. O portal e a authority de clientes continuam obrigatórios. `clients.py` permanece authority de contas/permissões consumida pelos adapters. `auth.py` ainda declara os percursos login/OAuth/logout e injeta `SessionOAuthStateStore`; a store SQLite atómica G48 permanece em laboratório. **Não foi importado `auth.py`**, porque o seu import lê configuração do host. Nenhum ficheiro de configuração/segredo foi lido.

## Trabalho paralelo G49

| Responsável | Branch/worktree | Tarefa e fronteira |
|---|---|---|
| Seth | Thread independente; G48 read-only | Auditoria concluída da G48 congelada; G49 não auditada. |
| Nexus | `feature/g49-module-extraction` / `integration-bo-g49-nexus` | Extrair catálogo declarativo/seleção/dependências para Core; preservar facade, handlers, templates e inicializadores. |
| Prism | `feature/g49-http-parity` / `integration-bo-g49-prism` | Impedir perda silenciosa de observações duplicadas e exigir evidência de conteúdo específica; não alterar fixtures congeladas nem policies. |
| Aegis | `feature/g49-oauth-state` / `integration-bo-g49-aegis` | Store SQLite host-injetada, schema explícito, consumo atómico e binding de sessão em módulo novo; testes sintéticos, sem wiring operacional. |
| Forge | `feature/g49-core-identity` / `integration-bo-g49-forge` | Boundary/factory Core para login/OAuth provider-neutral; só módulo novo e testes sintéticos se possível sem editar `auth.py`, `clients.py` ou configuração. |
| Vega | `feature/g49-dashboard-functions` / `integration-bo-g49-vega` | Worktree reservada; sem tarefa enquanto não houver interface concreta sem sobreposição. |

Todos os worktrees especializados foram criados na base completa G48 e separados da worktree central. As entregas não são consideradas completas até commit, revisão dos caminhos e hashes, resultados de testes e estado limpo.

## Próximos passos

1. Receber entregas e verificar alterações somente nas branches atribuídas.
2. Integrar seletivamente depois de confirmar contratos e conflitos; reexecutar testes dirigidos e suite completa.
3. Rever a lacuna de consumo atómico com cuidado: a nova store não será ligada ao bootstrap host nesta fase nem executada contra qualquer SQLite operacional.
4. Congelar uma candidata G49 com manifesto de ficheiros/hashes, suite e relatório; solicitar Seth read-only sobre esse SHA.
5. Iniciar geração seguinte noutra branch/worktree a partir da candidata congelada enquanto Seth audita.

## Riscos e limites

- Paridade HTTP incompleta; mutações de alertas/destinatários e rotas de login modular ausentes ou sem prova.
- OAuth operacional ainda vulnerável a callbacks concorrentes segundo Seth; nenhuma ativação operacional foi feita.
- O inventário inicial é estático. Não prova ausência de efeitos de todos os inicializadores nem configurações reais.
- Testes Linux Filer e Email legacy continuam ignorados.
- Sem push, publicação, deploy, CTs/Proxmox, rede/infraestrutura, serviços reais, credenciais/dados de clientes ou migrations operacionais.

## Parecer deste checkpoint

**Avanço confirmado:** worktree G49 isolada a partir da G48, baseline reproduzida, auditoria independente G48 recebida e frentes de implementação com ownership separado iniciadas. **Não há ainda mudança funcional integrada em G49.** Não declarar equivalência operacional, modularização completa ou conclusão da missão contínua.
