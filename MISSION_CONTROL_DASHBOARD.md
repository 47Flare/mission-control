# Mission Control — homepage operacional

A homepage reúne o estado observado e o catálogo de ferramentas. `/dashboard/` encaminha utilizadores para o contexto de conta selecionado; administradores usam `templates/dashboard.html`, clientes e delegados usam `/dashboard/client/` e `templates/client_portal.html`. O dock continua em `templates/_nav.html`.

## Estado e dados

O administrador recebe `monitor` de `auth.dashboard`, alimentado pelo comando de monitorização existente; só são aceites observações entre 60 segundos no futuro e 180 segundos no passado. Falhas confirmadas são vermelhas, estados pendentes ou a rever são amarelos, apenas verificações todas `ok` são verdes; sem dados recentes é desconhecido. As sondas TCP de alojamento, MariaDB e email indicam apenas acessibilidade de porta, não saúde do serviço. DNS e backups não têm aqui verificação integrada e são desconhecidos.

O cliente recebe de `clients.client_dashboard` apenas domínios e serviços visíveis na conta selecionada; `clients.monitor()` verifica a idade dos dados. Ausência de permissão, dados, domínio na resposta ou domínios monitorizados não significa funcionamento saudável. Falhas, avisos e ausência de dados têm precedência sobre o estado verde. O histórico e os detalhes usam rotas existentes.

## Ferramentas e acesso

`tool_catalog.py` define metadados, categorias, destinos e estados de capacidade; `templates/_tool_hub.html` apresenta as ferramentas e ações; `templates/_nav.html` apresenta a pesquisa flutuante em todas as páginas que usam o dock, com comportamento em `static/preferences.js`. A pesquisa procura nome, descrição e categoria; Ctrl+K abre, setas selecionam, Enter abre o destino e Escape fecha. Os resultados usam exclusivamente `dashboard_tools`, filtrados pela conta e permissões efetivas no backend; alterações de acesso são reavaliadas em cada carregamento. Categorias incluem alojamento, domínios e monitorização, dados e comunicação, suporte, infraestrutura e administração. Os estados distinguem operação disponível, inventário e integração parcial. Ficheiros e backups a pedido não estão disponíveis.

`auth.navigation_context` e `dashboard_catalog_context` reutilizam `clients.client_module_links`, permissões de tickets e o contexto selecionado. Permissões individuais, recursos associados, delegações e revogações continuam verificados no backend; o catálogo não concede acesso. A ação de criação de ticket exige permissão de gestão. Não existem novas APIs.

Para acrescentar uma ferramenta, inserir metadados bilingues e caminhos existentes em `tool_catalog.TOOLS`; para cliente, acrescentar primeiro o módulo à infraestrutura de permissões e ligações existente, com verificações no backend e testes de isolamento. Não expor uma funcionalidade como operacional apenas por existir uma rota. Testar conta sem acesso, delegação e revogação, além de navegação e estados vazios.

## Limitações

O resumo não substitui monitorização de infraestrutura, DNS, email, bases ou backups. Configurações de PHP, recursos e domínios são valores pretendidos e não comprovam aplicação. Email e SQL não disponibilizam operações reais. As sete provas antigas de escrita de email estão ignoradas enquanto essas operações continuam bloqueadas. Qualquer nova telemetria deve definir origem, validade e autorização antes de integrar a homepage.

## Ações rápidas personalizadas

As ferramentas visíveis nos cartões podem ser afixadas e desafixadas na homepage; os atalhos também têm um botão de remoção. No primeiro acesso, as quatro primeiras ferramentas acessíveis do catálogo são apresentadas como predefinição. A primeira alteração materializa a preferência; uma lista vazia permanece vazia. A ação de criação de ticket continua independente e exige permissão de gestão.

As tabelas SQLite `dashboard_pin_preferences` e `dashboard_pins` identificam o utilizador autenticado, a conta selecionada e a conta pela qual acede; o Superadmin usa um identificador derivado do subject. A ausência de linha de preferência significa predefinição, uma linha sem pins significa seleção vazia. `/dashboard/quick-actions` exige CSRF, valida a ferramenta contra o catálogo acessível e serializa as alterações numa transação. A apresentação filtra novamente os pins; uma revogação oculta-os sem os apagar, permitindo que reapareçam caso o acesso seja restaurado. Os pins nunca concedem permissões e as rotas de destino continuam a autorizar cada operação.

Para uma nova ferramenta elegível, adiciona o caminho e metadados ao catálogo e garante que o caminho de cliente participa no cálculo de permissões existente. As preferências já personalizadas não são substituídas por novos valores predefinidos.
