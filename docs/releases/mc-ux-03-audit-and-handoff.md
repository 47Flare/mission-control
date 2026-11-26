# MC-UX-03 — auditoria e handoff

Data: 2026-11-26  
Ambiente observado: `https://mc.47flare.com` (DEV, CT 47000)  
Branch: `feature/mc-ux-03`

Release DEV ativa: `/opt/47flare-core-standalone/releases/mc-ux-03-61d59b2`  
Release anterior preservada: `/opt/47flare-core-standalone/releases/mc-core-smtp-public-host-5bd622f`  
Backup SQLite online: `/opt/47flare-core-standalone/backups/standalone-before-mc-ux-03-61d59b2-20261126T000000Z.sqlite3` (`integrity_check=ok`).

## Correções Core

- A marca do cabeçalho comum em `client_base.html` apontava para `/favicon.svg`, que não é servido pelo Core ativo. Passa a usar `/dashboard/brand.svg`, o SVG já servido pelo Core e usado pela dock.
- O Shell comum reservava espaço inferior insuficiente para dock e pesquisa fixa. Aumentado o espaço inferior das páginas `client_base.html` e `dashboard_modular.html` para 180 px, incluindo viewport móvel.
- O template de Mail Server do Core mostra endpoint, credencial configurada, último teste e ação de diagnóstico; não expõe credenciais. A lista JMAP veio de `maily/templates/maily/settings_mail.html`, que pertence ao plugin Maily. Ficou fora desta alteração Core para respeitar a propriedade do plugin; requer handoff ao dono.

## Auditoria funcional no navegador

Verificadas as páginas Dashboard, Ticker, Email Triage, Domain Watcher, SQL Manager, SFTP Manager, Mail Server, Settings, Administração e Servers Manager, em sessão já autenticada. O Dashboard, SQL Manager, Mail Server, Settings e Administração apresentam o Shell comum; Ticker, Email Triage, Domain Watcher, SFTP Manager e Servers Manager não o apresentaram.

Em viewport CSS de 390 × 844, Dashboard não tinha overflow horizontal. Mail Server tinha `scrollWidth=406` para `clientWidth=380` (26 px de overflow), associado à lista técnica do template Maily. A dock e pesquisa são fixas; o espaço reservado foi ampliado nos templates Core, mas não corrige a base CSS separada do Maily. Não foram submetidas ações de mutação.

## Handoffs aos donos de plugins

### Ticker — dono do plugin

As rotas `/ticker/` e `/ticker/triage` não usavam o Shell. A primeira mostra “Pedidos de suporte”; a segunda, “Email triage” e “Search tickets”, sem enquadramento de finalidade. Integrar estas vistas no template/base do Mission Control via mecanismo suportado pelo host, sem navbar/dock própria; manter catálogo/menu e autorização existentes. O dono deve confirmar a finalidade de Email Triage antes de acrescentar texto de produto. Validar viewport móvel e estados vazios/erro.

### Domain Watcher — dono do plugin

`/domain-watcher/` não apresentava a navegação Shell. Integrar no layout host/Shell, usando tokens, formulários, cards e tabelas comuns, preservando rotas e checks de permissão. Testar navegação de retorno, conta/contexto selecionado, desktop e mobile.

### SFTP Manager — dono do plugin

`/sftp-manager/` expôs diretamente o JSON `integration_not_configured` e texto técnico. Substituir a apresentação por estado vazio “Integração SFTP não configurada”, explicação curta e caminho de ajuda adequado, mantendo o erro técnico em telemetria/log seguro e sem vazar configuração. Integrar no Shell host; não alterar integração/segredos.

### Servers Manager — dono do plugin

`/servers-manager` não apresentou Shell. Integrar a vista no layout host e nos componentes/tokens compartilhados, sem duplicar a dock/menu; preservar autorização e contexto.

### SQL Manager — manter a integração existente

`/sql-manager` já apresentava menu, pesquisa, conta e dock comuns. Não duplicar o Shell; confirmar com o dono do plugin que a base estende `client_base.html`/contrato host e testar as operações autorizadas na missão própria.

### Maily — confirmar estado no plugin

A rota Mail Server activa pertence ao Maily, estende `maily/client_base.html` e apresenta o Shell. A lista JMAP é renderizada directamente em `<ul>` a partir de `last.capability_list`; mover esse bloco para `<details><summary>Diagnóstico avançado</summary>…</details>`, preservar todos os itens/ações e garantir quebra de tokens longos sem overflow. Usar o shell/tokens host e manter os dados de estado/ligação visíveis. Não alterar o backend nem segredos.

## Sistema visual

A base Core existente é `client_base.html` + `_nav.html`, com variáveis de tema, `.group`, `.client-row`, `.dock`, inputs, botões e foco visível. O Dashboard modular tem estilos próprios para os cards e navegação global injetada pelo host. Não se introduziu um segundo design system nem API SDK nesta alteração; os plugins precisam de adotar a composição/base do host.

## Limites e validação após alteração

A auditoria browser real foi feita antes e depois da publicação, apenas em leitura. O cabeçalho apresenta agora a marca Core sem imagem quebrada. A rota Dashboard confirmou o Shell e navegação; a rota Mail Server confirmou o Shell e os dados de estado, mas ainda tem a lista JMAP extensa e overflow móvel. O serviço standalone permaneceu `active/running`; o teste de sintaxe Jinja passou e a cópia SQLite passou `PRAGMA integrity_check=ok`. Os testes pytest não foram executados porque o runtime Python local não arrancou e o CT não tem pytest instalado. Email Triage continua sem descrição da finalidade, a confirmar pelo dono Ticker. Os plugins abaixo carecem de trabalho próprio.
