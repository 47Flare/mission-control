# MC-UX-03 — auditoria e handoff

Data: 2026-11-26  
Ambiente observado: `https://mc.47flare.com` (DEV, CT 47000)  
Branch: `feature/mc-ux-03`

## Correções Core

- A marca do cabeçalho comum em `client_base.html` apontava para `/favicon.svg`, que não é servido pelo Core ativo. Passa a usar `/dashboard/brand.svg`, o SVG já servido pelo Core e usado pela dock.
- O Shell comum reservava espaço inferior insuficiente para dock e pesquisa fixa. Aumentado o espaço inferior das páginas `client_base.html` e `dashboard_modular.html` para 180 px, incluindo viewport móvel.
- O template de Mail Server observado no release ativo já mostra endpoint, origem/estado da credencial, resultado do último teste e ação de diagnóstico; não expõe credenciais. O template não contém a lista JMAP observada durante a auditoria, pelo que não se removeu nem escondeu qualquer capacidade sem identificar o proprietário/rota efetiva dessa lista. A validar antes de alterar.

## Auditoria funcional no navegador

Verificadas as páginas Dashboard, Ticker, Email Triage, Domain Watcher, SQL Manager, SFTP Manager, Mail Server, Settings, Administração e Servers Manager, em sessão já autenticada. O Dashboard, SQL Manager, Mail Server, Settings e Administração apresentam o Shell comum; Ticker, Email Triage, Domain Watcher, SFTP Manager e Servers Manager não o apresentaram.

Em viewport CSS de 390 × 844, Dashboard não tinha overflow horizontal. Mail Server tinha `scrollWidth=406` para `clientWidth=380` (26 px de overflow), associado a conteúdo técnico extenso. A dock e pesquisa são fixas; o aumento do espaço reservado reduz a sobreposição no fim do conteúdo. Não foram submetidas ações de mutação.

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

A rota Mail Server do Core apresenta o Shell. A navegação Maily não foi encontrada como ferramenta ativa separada no catálogo desta composição. O dono deve confirmar o estado de integração da interface e, se publicada, usar o Shell e o sistema de estilos do host.

## Sistema visual

A base Core existente é `client_base.html` + `_nav.html`, com variáveis de tema, `.group`, `.client-row`, `.dock`, inputs, botões e foco visível. O Dashboard modular tem estilos próprios para os cards e navegação global injetada pelo host. Não se introduziu um segundo design system nem API SDK nesta alteração; os plugins precisam de adotar a composição/base do host.

## Limites e validação após alteração

A auditoria browser real foi feita antes da publicação e apenas em leitura. Depois da alteração, validar novamente ícone, scroll final/overlap e overflow em desktop/mobile, navegação Shell e permissões; os plugins carecem de correção pelos respetivos donos. Não foi possível validar Maily/Email Triage pelo seu código ou contrato nesta missão. A lista JMAP e o percurso que a gerou ainda precisam de identificação.
