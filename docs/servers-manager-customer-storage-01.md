# MC-STORAGE-PROVIDERS-01 — Servers Manager

## Estado

O contrato `Customer Storage Accounting v1` foi consultado na branch Atlas `feature/mc-customer-storage-01` (blob `0141ab9b52d93a65f800342683473ad164caabeb`). A release ativa observada no DEV é `atlas-customer-storage-01-scope-a3178ad`; Core e worker estão ativos, health 200, Servers Manager 1.5.11 ativo.

**A medição real de ficheiros ainda não está implementada nem publicada pelo Servers Manager.** A contabilização do Core e a ficha de cliente estão disponíveis, mas falta uma fonte autorizada para obter os bytes ocupados no hosting. Não foi inventado um endpoint ou adapter, não se consultaram caminhos locais nem foram contactados servidores.

## Contrato Core disponível

O Core injeta `plugin_ports["core.customer_storage"]` apenas para plugins aprovados pela allowlist host-owned `PluginSource.port_keys`. O contrato documenta `port.record(resource_id, usage_bytes, assigned_bytes, state, measured_at)`. O `resource_id` tem de ser o ID canónico do Resource Registry. O Core deriva conta, tipo, serviço e proprietário, valida estado/época/associação e agrega a leitura. A porta aceita apenas `measured`, `estimated`, `stale` ou `unavailable`; ausência/falha deve usar valor nulo e nunca zero.

O manifesto não concede a porta. A entrada host-owned de Servers Manager precisa de allowlistar exatamente `core.customer_storage` antes de a porta lhe ser injetada. Mesmo com a porta aprovada, esta apenas grava uma medição já obtida; não consulta o hosting.

## Fonte de medição em falta

O contrato de descoberta do Resource Registry permite identificar recursos e relações; não dá acesso a bytes de ficheiros. A inspeção dos contratos disponíveis do Filer também não encontrou um serviço operacional de tamanho de árvore consumível por plugins:

- O read adapter Filer é configurado explicitamente e está ausente por omissão; sem ele as rotas devolvem 503.
- O protocolo documentado suporta `list` e `read`, não medição recursiva nem uma operação de contabilização.
- Não existe contrato público de plugin-para-plugin para invocar essa leitura. O Servers Manager não importa nem consulta a persistência do Filer.

Por isso, não existe mecanismo autorizado atual para medir sites/alojamentos em produção DEV a partir deste plugin. A configuração privada dos agentes, raiz do alojamento e transporte não pode ser inferida nem substituída por `os.walk`, SSH, SFTP arbitrário ou acesso às tabelas de outro plugin.

## Contrato host-owned mínimo para desbloquear

1. Aprovar `core.customer_storage` para o `PluginSource` de `servers-manager`.
2. Disponibilizar uma capacidade oficial e read-only de consulta ao hosting, vinculada pelo Core a uma conta/hosting ativo e autorizado. Deve devolver bytes efetivamente observados, timestamp UTC e conclusão explícita; timeout, acesso negado ou enumeração incompleta têm de falhar como desconhecido.
3. Permitir que o provider resolva o caminho/root no host sem o aceitar do browser nem o expor nos metadados Registry. A autorização tem de ser revalidada no início e no fim da consulta.
4. Definir unidade canónica e deduplicação: a leitura do alojamento representa a unidade agregada; leituras por site só podem ser somadas quando a relação e os roots garantirem que não se sobrepõem. Roots partilhados/ambíguos tornam o roll-up desconhecido, não zero.
5. Expor apenas o ID canónico Registry e o resultado mínimo ao Servers Manager; auditar consulta e resultado sanitizados em MC-LOGS-02 sem caminho absoluto, nomes de ficheiro ou payloads.

Depois de existir essa capacidade, o plugin pode chamar `core.customer_storage.record` uma vez por recurso canónico ativo. Para hosting/site, o estado deve ser `measured` só quando a consulta estiver completa e representar espaço real; atribuição de quota permanece `assigned_bytes=null` quando não houver limite de serviço. O Core já trata o hosting como unidade de armazenamento preferida e sites como breakdown alternativo, sem somar valores incompletos/ambíguos.

## Observação no DEV

Na ficha administrativa da conta sintética B `Atlas Servers Manager Test B 20261114`, o Core apresenta:

- Consumo real: `Incomplete`.
- Subtotal conhecido: `0.000 GB`.
- Cinco medições em falta/desatualizadas.
- Quota atribuída e disponível: desconhecidas.
- Quota global: não definida; aplicação `monitoring_only`.

O subtotal zero é apenas a soma dos valores conhecidos — não é apresentado nem tratado como consumo total zero. Não foi registada nenhuma medição de storage pelo Servers Manager e nenhum recurso/inventário foi alterado.

## Resultado desta missão

Não foi construída wheel nem publicado novo código no DEV, porque falta a fonte autorizada de bytes e a aprovação host-owned da porta. Uma publicação agora não conseguiria produzir uma medição real e poderia substituir estado válido por desconhecido. O código instalado permanece Servers Manager 1.5.11. Próxima ação necessária do Atlas: disponibilizar/allowlistar a capacidade de consulta hosting descrita acima; depois disso, o Servers Manager pode integrar e validar com recursos sintéticos A/B.
