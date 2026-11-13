# Core2 reference plugin — exercício no standalone DEV

**Data:** 2026-11-12 13:35 WET  
**Referência contratual estável:** branch `feature/atlas-plugin-contract-v1`, commit `1d110fb47fc67bb8bc19a2bd4b46d3e18dd68e09`.  
**Implementação operacional:** branch `feature/atlas-plugin-standalone`, código carregado no release commit `7c6c2f116256a7ad91739eb6ff4a6b63cd907887` (prefixo `7c6c2f1`).  
**Runtime do plugin:** `core2-reference` 1.0.0, Core Plugin API 1.1.0.

## Âmbito e release

A primeira integração independente foi exercitada na instância standalone DEV do CT 47000, unidade `47flare-core-standalone.service`, processo `flarecore`. O `WorkingDirectory` observado depois da aplicação era:

`/opt/47flare-core-standalone/releases/atlas-plugin-standalone-7c6c2f1/app`

A release anterior permanece preservada em:

`/opt/47flare-core-standalone/releases/atlas-core2-phase-b-44a60ae/app`

O artefacto offline da release 7c6c2f1 tem SHA-256 `3390a98e76a31da370e2da6e7b407db0dc36971322d89ff700220d0fd41207a1`. A wheel aprovada `47flare_core2_reference_plugin-1.0.0-py3-none-any.whl` tem SHA-256 `f6287ab74c2b7bd0cc7622714ff593f5d2446ac6df5c29c7bec49f74c0346793`. A distribuição fica na venv standalone; a sua instalação física e aprovação são operações do host, distintas da ativação no Dashboard.

O catálogo privado do host reside em `/opt/47flare-core-standalone/instance/plugins.json`. O exemplo foi aprovado por `PluginDistributionSpec` através do mesmo resolver/validador/importer usado pelas demais fontes. Não foi criado um caminho de instalação especial, endpoint de upload ou código específico para o plugin. O catálogo e a wheel não são versionados no Git.

## Backup e integridade

Foram usados backups SQLite consistentes feitos pela Online Backup API, guardados fora do repositório, em diretórios privados. Antes da primeira publicação:

- `/var/backups/47flare-core-standalone/atlas-reference-plugin-f896424-before/standalone.sqlite3.backup` — SHA-256 `93982b94cbb2a5c6649c203e0348c4e1eff6de5692702e1be7da709ffd8e4d48`.
- `/var/backups/47flare-core-standalone/atlas-reference-plugin-f896424-before/plugin-state.sqlite.backup` — SHA-256 `c5c7ff34df7319ec73242ea462622e734f5ab4629961d113ccd17729482b96ae`.

Antes da correção final da navegação:

- `/var/backups/47flare-core-standalone/atlas-plugin-nav-7c6c2f1-before/standalone.sqlite3.backup` — SHA-256 `93982b94cbb2a5c6649c203e0348c4e1eff6de5692702e1be7da709ffd8e4d48`.
- `/var/backups/47flare-core-standalone/atlas-plugin-nav-7c6c2f1-before/plugin-state.sqlite.backup` — SHA-256 `b3b7f89dd9c08bb21f34ac8a87c63543f2b05c8c2376c5e72852da79c526abdf`.
- Wheel preservada nesse diretório privado — SHA-256 `f6287ab74c2b7bd0cc7622714ff593f5d2446ac6df5c29c7bec49f74c0346793`.
- Cópia aprovada de `plugins.json` antes da desinstalação — SHA-256 `28b78030b934db5757c44e170d74feada7ee48faa24efd6697bd6b83f905c672`.

Os quatro snapshots SQLite listados passaram `PRAGMA integrity_check`; o resultado foi `ok`. A base operacional identificada é `/opt/47flare-core-standalone/instance/standalone.sqlite3`; o estado dos plugins fica isolado em `/opt/47flare-core-standalone/instance/plugin-state.sqlite`. Ambos os ficheiros operacionais também passaram a verificação de integridade depois do ciclo. Não foi necessário alterar dados de clientes nem restaurar bases.

## Validação operacional e ciclo de vida

A validação usou o HTTPS público `https://core.47flare.com` e Chrome real com sessão Superadmin já autenticada. A firewall impede o teste local por loopback/LAN em algumas origens; não se alterou a rede nem o proxy partilhado.

| Passo | Resultado observado |
|---|---|
| Instalar wheel aprovada na venv | O Plugin Manager reconheceu `core2-reference` 1.0.0 como instalado e inicialmente desativado. |
| Ativar | Alteração administrativa CSRF ficou pendente; após reiniciar apenas o serviço standalone, o manager mostrou ativo/aplicado. |
| Manifesto e navegação | A entrada “Estado de referência” apareceu na secção de extensões do Dashboard. O primeiro teste encontrou uma restrição do shell a links fora de `/dashboard/`; foi removida a restrição prefixada e a navegação passou a resolver caminhos GET locais permitidos pelo Flask. |
| Acesso autenticado | O Chrome abriu `/reference/status` e recebeu `200` com `{"plugin":"core2-reference","status":"ok"}`. O endpoint não devolve dados de conta. |
| Sem sessão | Durante a ativação, pedido HTTPS anónimo ao endpoint recebeu `401`. |
| Desativar | A alteração aplicada na composição seguinte removeu a rota; pedido ao endpoint recebeu `404`. `/core/health` continuou a responder `200`. |
| Reativar e desativar novamente | O ciclo repetiu-se; a autorização foi avaliada pelo guard Core em cada pedido. |
| Desinstalar | Depois de desativado, removeu-se a entrada privada do catálogo e a wheel da venv; a rota ficou ausente e o Core continuou saudável. Não se apagou qualquer store de plugin. |
| Reinstalar | Wheel e aprovação do host foram repostas. O plugin apareceu novamente como instalado, porém `desired=disabled`, `applied=disabled`; a rota continuou `404`. A reinstalação não reativou autorizações anteriores. |

O último restart reconciliou o estado pendente que a página já aberta ainda mostrava como “ativo”; numa nova navegação ao Plugin Manager, Chrome apresentou os estados atual, pretendido e aplicado como **Desativado**. O histórico visível reteve eventos de ativação/desativação. A unidade ficou ativa, a release atual permaneceu a `7c6c2f1`, `/core/health` respondeu `200` e o endpoint da extensão ficou `404`, como esperado desativado.

Testes automatizados da composição, autorização, registry e lifecycle: **41 aprovados**. A suite cobriu a referência ausente, instalada/desativada, ativa, rota protegida, menu, desativação/revogação e reinstalação desativada. `git diff --check` também passou. A prova real de HTTPS/Chrome complementa — não substitui — os testes automatizados.

## Ciclo de vida e rollback

O procedimento real está detalhado em [instalação e desinstalação v1](../PLUGIN_INSTALL_UNINSTALL_V1.md): instalar artefacto fora do Git e aprovado, atualizar catálogo privado, ativar no Plugin Manager, reiniciar o standalone, verificar menu/rota/health; para remover, desativar e reiniciar primeiro, remover entrada e wheel apenas depois, reiniciar e verificar health; para reinstalar, repetir aprovação e manter o estado desativado.

A versão anterior do código foi preservada. O caminho de reversão validado para a funcionalidade é desativar/remover a entrada do catálogo e reiniciar, mantendo o Core sem a extensão. Não restaurar backups SQLite sobre escritas posteriores. A release `atlas-core2-phase-b-44a60ae` está preservada como artefacto anterior, mas o rollback por downgrade de código requer primeiro verificar compatibilidade do seu gestor de estado com o `plugin-state.sqlite` atualizado; não é seguro presumir essa compatibilidade.

## Limites encontrados

| Área | Estado | Impacto para autores de plugins |
|---|---|---|
| Armazenamento próprio isolado | `plugin_ports` aceita adapters fornecidos pelo host, mas ainda não existe `StoragePort` genérica no SDK. | Bloqueia plugins que precisem de persistência própria entregue pelo Core. Um plugin sem dados próprios, como esta referência, não é bloqueado. Não guardar estado em tabelas de outro plugin. |
| Templates comuns de email | `email_integrations` é metadata; o envio de convites existente é privado ao host e não há porta universal de templates/envio. | Bloqueia plugins que dependam de templates ou envio comum do Core. Não bloqueia plugins sem email. |
| Catálogo de serviços automático | `manifest.services` declara IDs; não cria nem associa serviços automaticamente. Registos/associações e adapters continuam explícitos no Core. | Não bloqueia a referência nem plugins que não provisionem serviço. Bloqueia onboarding automático de serviços declarados até haver integração de catálogo/adapters. |
| Isolamento de execução | Código Python executa no processo Core, sem sandbox de processo. | O host tem de rever e aprovar artefacto e dependências; o loader não é fronteira para código malicioso. |
| Contexto de conta | A referência usa `core:authenticated`, não acede a recursos nem persiste dados. | Demonstrou autenticação Core, mas não pretende provar isolamento multi-conta de recursos de negócio. Essa prova pertence a um plugin com recursos próprios e políticas de conta. |

Assim, os três contratos avaliados não impedem a integração de um plugin stateless com rota autenticada. O armazenamento e email comum são bloqueadores apenas para plugins que precisem dessas capacidades; o catálogo de serviços é evolução posterior para onboarding/provisionamento, não requisito da referência.
