# Atlas DEV — composição comum do worker de plugins

- **Release:** `atlas-plugin-worker-composition-c5f0bfc`
- **Código:** `feature/atlas-plugin-worker-state` em `c5f0bfc` (`fix(core): align plugin worker with applied composition`)
- **Data:** 2026-11-14
- **Objetivo:** eliminar divergência entre a release Core web e a release do worker, validar Desired/Applied antes de tarefas e limitar retries systemd.

## Causa

O Gunicorn usava `atlas-domain-watcher-diag-20b39ce`, enquanto o worker estava fixado em `atlas-ticker-host-allowlist-c5978b5`. A versão antiga de `core/standalone.py` exigia igualdade entre IDs do catálogo privado e as fontes aprovadas carregadas pelo Core. O host também fornecia fontes aprovadas pelo próprio Core fora do catálogo externo; a validação antiga rejeitava essa composição com `an approved plugin distribution is unavailable or invalid`. A correção genérica dessa comparação foi introduzida em `31b5a44`, mas o drop-in do worker continuou a apontar para a release anterior.

## Alteração aplicada

- Release completa e isolada em `/opt/47flare-core-standalone/releases/atlas-plugin-worker-composition-c5f0bfc`.
- `current` aponta para a release; os dois serviços usam `/opt/47flare-core-standalone/current/app`.
- O worker exige estado desejado/aplicado coerente e uma composição reconhecida antes de arrancar tarefas; volta a validar imediatamente antes de cada callback.
- O worker falha fechado se o estado mudar, faltar ou divergir. Os retries systemd têm limite e atraso para evitar restart storms.
- Não houve migration nem escrita direta nas bases operacionais para alterar estado de plugin.

## Backup privado e rollback

Backup consistente em `/opt/47flare-core-standalone/backups/atlas-worker-composition-c5f0bfc-20261114T203127Z`. Foram criadas cópias SQLite pela Online Backup API de nove bases e todas passaram `PRAGMA integrity_check`. Configuração da instância e unidades/drop-ins também foram preservadas fora do Git.

- SHA-256 do manifesto privado de backup: `8a2048b10ec09c3b1eb58ca03437a46a1eeef9e43b3aa8b8cb93b0eb8c1a9cde`.
- SHA-256 do arquivo privado de systemd: `a4bf456912a298171f4e2741ebc002fe7acb76ea168b2327ca98ca571e78ad68`.
- SHA-256 do arquivo privado da configuração de instância: `cbef6ed10bba1436ec9e6bc2e6de7f5f1001c850d5e0ffec4997517be87ed318`.
- A release anterior `atlas-domain-watcher-diag-20b39ce` foi preservada.
- Rollback de código: trocar atomicamente `current` para `releases/atlas-domain-watcher-diag-20b39ce` e reiniciar apenas Core e worker standalone. Manter os overrides comuns `current/app`; não restaurar SQLite sobre operações posteriores.

## Validação

- Suíte Core: **1.147 aprovados, 18 ignorados**.
- Testes direcionados worker/estado/composição: **32 aprovados**.
- `pip check`: sem dependências quebradas.
- HTTPS `/core/health`: HTTP 200; listener LAN `192.168.1.100:18770` presente.
- O worker carrega a release `current` e deteta as divergências de estado antes de agendar qualquer tarefa.
- A base Domain Watcher contém zero domínios, monitores, resultados e eventos; não foi realizada qualquer verificação de domínio nem enviada notificação.

## Bloqueio do plugin, entregue ao Domainer

O worker está instalado, mas permanece parado por segurança. O registo operacional mostra `domain-watcher` **Desired=Active, Applied=Disabled**, com tentativas de ativação terminadas em `plugin_not_enabled` (revisões 1 e 3). Portanto, não existe handler de tarefa ativa a executar. A distribuição instalada declara `domain-watcher:probe` a cada 60 segundos, mas o Core corretamente não a agenda enquanto a composição web não confirmar o plugin ativo. A causa concreta da inicialização do plugin não foi alterada nesta entrega; cabe ao Domainer corrigir e voltar a ativar pelo Plugin Manager.

Depois de o Domainer produzir `Desired=Active` e `Applied=Active`, reiniciar a composição web (o worker acompanha o ciclo) e confirmar que `domain-watcher:probe` aparece no scheduler e termina sem erro. Fazer o primeiro probe apenas após coordenação explícita com o Domainer.
