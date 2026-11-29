# Estado de desenvolvimento e fronteiras do Mission Control

**Revisto:** 29-11-2026. Para o snapshot de versões/release e o respetivo grau de evidência, consultar [o guia central do ecossistema](ECOSYSTEM_GUIDE.md). Este documento separa produto modular, aplicação antiga e fixtures locais.

## Core modular publicado

O Mission Control DEV usa a linha modular Core 2.0: Core de identidade/autorização, Dashboard Shell, Plugin Manager, composição, worker e extensões host-owned. A última release reportada no contexto da revisão foi `atlas-mc-google-invite-account-entry-01-9f5cd9e`; não foi reconfirmada no runtime ao rever estes documentos. Antes de qualquer operação, consulta o estado com o procedimento oficial e regista o resultado observado.

Topologia conhecida: CT 47000 hospeda Core/composição e serviços relacionados; CT 47001 hospeda edge/proxy e infraestrutura partilhada; CT 47003 foi utilizado como laboratório SQL/phpMyAdmin. O CT 247 é um serviço MariaDB real e não está no âmbito normal de testes sintéticos. Identificadores e responsabilidades têm de ser reconfirmados antes de uma intervenção.

As URLs canónicas e os papéis dos hosts podem evoluir. `https://mc.47flare.com` é o domínio público reportado para Mission Control e `/auth/google/callback` para OAuth. `https://47flare.com/dashboard/` aparece em registos do painel legado. Verifica configuração e release antes de afirmar equivalência entre domínios.

## Legado Flask e laboratório local

O checkout mantém `panel/`, módulos Flask/SQLite antigos e `dev/run_local.py`. Esses componentes são legado/fixture de desenvolvimento, não comprovam o comportamento do Core modular, da sessão Google real, do Plugin Manager, Gateway, worker ou plugins instalados.

As fixtures locais devem usar dados artificiais e não ser expostas à rede. Esquemas em `migrations/` de legado são referências de implementação; não são automaticamente um motor de migrações operacionais.

## Ambiente e dados

- Distingue Git, artefacto construído, distribuição instalada, composição Desired/Applied/Active e release Core ativa: são estados separados.
- Não consultar/escrever SQLite operacional diretamente; usa contratos e APIs oficiais.
- Não usar contas/recursos comerciais em testes. Cliente sintético deve continuar isolado e identificado.
- Customer Storage foi reportado em `monitoring_only`; leitura desconhecida/parcial não é zero nem consumo físico confirmado. Confirma o estado no ledger/runtime antes de reportar.
- Não assumir que proxy HTTP 200 significa Gateway Host ativo, nem que serviço “active” significa integração funcional.

## Alterações e publicação

Usa branch/worktree exclusiva, confirma concorrência e segue [AGENTS.md](../AGENTS.md). Publicação DEV requer autorização aplicável e o procedimento oficial Core ou Plugin; backup e rollback têm de ser definidos antes de aplicar. Não alterar serviços partilhados, CT 247 ou contas/clientes sem autorização específica.

As afirmações históricas de funcionalidades (por exemplo Email Manager desativado, gestão SQL indisponível ou release específica) em documentação do legado aplicam-se apenas à implementação e data que as descreve. Não as extrapoles para a linha modular sem confirmação atual.
