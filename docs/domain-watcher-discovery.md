# Domain Watcher — descoberta DW-01

## Base de trabalho

- Branch: `feature/domain-watcher`.
- Base: `integration/g63-1-core-standalone`, commit `c035865`.
- A worktree está isolada em `worktrees/worktrees/domain-watcher` devido à disposição do worktree de origem. Não é o checkout `panel` legado nem a instância DEV publicada.
- Contrato documental identificado: Plugin SDK v1.0; contrato de execução Core API `1.1.0`.

## Contratos identificados

O plugin é um package Python independente, com `manifest.json`, entry point `create_plugin()` e lifecycle `register`, `initialize`, `shutdown`. O host aprova explicitamente a distribuição e a composição; instalar uma wheel não ativa o plugin. O plugin anuncia permissões por rota/método através do `PluginContext`, e o Core valida autorização e CSRF. Menu PT/EN é declarativo e não constitui autorização.

O Core é a autoridade de identidade, conta ativa e permissões. Os handlers devem validar propriedade/escopo do recurso em cada operação; IDs enviados pelo browser não são prova de acesso. Capacidades aprovadas entre plugins chegam por `CoreServices.plugin_ports`, limitadas pelo host. Não se deve importar módulos privados de outro plugin nem aceder às tabelas Core.

## Lacunas relevantes para DW-01

| Capacidade | Estado apurado | Consequência |
|---|---|---|
| Manifesto, lifecycle, rotas protegidas, CSRF e menu PT/EN | Disponível | Adequado à integração do plugin e dashboard via composição do host. |
| Identidade/conta/autorização | Disponível no Core | Usar contexto e decisões do Core; confirmar os nomes concretos de permissões/portas na implementação. |
| Armazenamento plugin-owned | Sem contrato uniforme aprovado | Não aceder a SQLite/tabelas do Core. É necessária store dedicada fornecida/aprovada pelo host; sem ela, handlers persistentes ficam fechados. |
| Eventos/notificações Atlas | Sem contrato uniforme confirmado | Não declarar email/push operacional. Definir adaptador mínimo como lacuna até existir serviço oficial. |
| Tarefas periódicas/scheduler supervisionado | Não identificado no SDK v1 | O motor não pode ser executado em handlers; precisa de worker/host scheduler com contrato explícito. |
| Rede de monitorização | Plugin no mesmo processo, sem sandbox | SSRF e limites têm de ser aplicados no cliente de rede; execução deve ser isolada operacionalmente antes de ativação real. |
| Catálogo/distribuição e enable/disable | Aprovação host-owned; composição nova, sem hot-unload | Desativação requer composição/restart controlado pelo host; não há ativação autónoma pelo plugin. |

As verificações DNS TXT, incidentes, retenção, manutenção, controlo de observabilidade e UI administrativa são responsabilidade funcional ainda não encontrada como serviço pronto do SDK. Não serão simuladas como capacidades do Core.

## Plano técnico

1. Fechar o inventário dos contratos concretos de contexto, permissões, portas, settings e distribuição na revisão-base.
2. Implementar componentes independentes `domains` e `monitoring`, com interfaces de persistência/clock/DNS/HTTP injetáveis e bloqueio seguro quando adapters oficiais faltarem.
3. Construir regras de isolamento, desafios DNS, SSRF, saúde de observação e máquina de incidentes em serviços sem acoplamento à interface.
4. Integrar rotas, navegação e ecrãs responsivos através do SDK; preferências/manutenção/notificações apenas através dos contratos disponíveis.
5. Testar com DNS/HTTP simulados e documentar claramente as capacidades operacionais e as dependências do host.

## Limites

Esta descoberta não autoriza deploy nem alterações aos serviços partilhados. A atividade nesta branch até aqui é apenas inspeção e documentação; nenhuma capacidade Domain Watcher está operacional ainda.
