# MC-UX-04 — auditoria funcional e percurso administrativo

**Estado:** candidata na branch GitHub; não publicada.  
**Branch:** `feature/mc-ux-04`, criada a partir da árvore do MC-UX-03 (`060f322`).  
**Âmbito:** templates Core e documentação. Sem alterações a RBAC, contratos, esquema, dados, lógica de negócio ou plugins.

## Demonstração: cliente com 3 sites, 6 caixas e 50 GB

### O que o Core permite fazer agora

1. Em **Pacotes e limites**, criar uma oferta com nome/descrição, funcionalidades e permissões abrangidas. A secção opcional de limites aceita valores por `service_key`; cada chave/limite/unidade tem de ser definida e lida pelo serviço/plugin activo que a declarou. O Core guarda o limite na versão do pacote e fornece-o ao serviço através da capacidade existente.
2. Em **Criar cliente**, criar a conta e identidade pendente do responsável, escolher um pacote já existente, associar serviços do catálogo e, opcionalmente, pedir o envio de um convite. A operação não cria sites, caixas, armazenamento ou recursos remotos. O pacote personalizado desta ficha não inclui limites quantitativos; para isso, preparar o pacote primeiro.
3. Em **Serviços**, gerir o catálogo e ligar uma entrada à conta com uma referência. Uma entrada de catálogo só pode ser associada uma vez à mesma conta. O estado/registo de associação é metadado do painel, não provisionamento.
4. Em **Contas de clientes → Recursos da conta**, consultar recursos e relações que os serviços registaram. A página é somente de leitura; não cria nem altera os recursos do plugin.
5. Em **Utilização e limites** (a página Core antiga de recursos), consultar a utilização disponível e guardar intenção de quota de disco/inodes por alojamento. Os valores não são enviados ao servidor e não representam um limite agregado da conta.

### Resultado para o cenário solicitado

- **Conta e responsável:** configuráveis no Core, atribuindo um pacote preparado.
- **3 sites:** o Core não cria nem gere três sites. O catálogo de serviços não é um provisionador e a relação de serviço é única por entrada/conta. A criação e gestão de cada site requer um plugin/serviço de alojamento com essa operação e a sua integração explícita.
- **6 caixas de email:** o Core não cria caixas individuais. Associar um serviço de email não as cria; o fluxo de caixas pertence ao serviço/plugin de email e tem de ser validado à parte.
- **50 GB globais:** não existe no Core uma quota global transversal a sites e email. Um pacote pode guardar um limite numérico por chave de serviço declarada, mas isso só tem efeito se o serviço que possui a chave o ler e aplicar. A página antiga permite apenas guardar valores pretendidos por alojamento; não soma nem limita o armazenamento total da conta.

Não se dividiu o total por site nem se atribuíram 50 GB a cada site: a missão não define esse critério e o Core não implementa quota global.

## Problemas de compreensão identificados

- O Dashboard não indicava por onde começar uma tarefa de cliente nem distinguia preparar oferta de criar conta.
- “service_key”, JSON e direitos/permissões apareciam na superfície normal de pacotes sem explicar que dependem de contrato do serviço e que não provisionam recursos.
- A ficha de cliente sugeria que o pacote personalizado podia cobrir limites que só podem ser definidos no formulário de pacotes.
- O catálogo de serviços não explicava a restrição de uma associação por entrada/conta.
- “Infraestrutura”, “Resource Registry” e estados técnicos tornavam pouco clara a finalidade da página; a página de recursos apresentava bytes e não distinguia configuração pretendida de aplicação real.
- Administração reunia contas, pessoas, permissões e operação técnica sem uma orientação inicial por tarefa.

## Alterações nesta candidata

- Dashboard: acrescenta atalhos orientados a tarefas para Superadmin, apenas quando as rotas existentes estão disponíveis.
- Criar cliente: explica o que a operação inclui, o que não provisiona e encaminha quem precisa de limites quantitativos para preparar o pacote antes.
- Pacotes: organiza a sequência oferta → catálogo → atribuição; move JSON para detalhes avançados, explica o vínculo a `service_key` e remove a ideia de quota global. Limites guardados passam a ser consultáveis de forma recolhida.
- Serviços: explica catálogo, associação única e ausência de provisionamento; torna estados de associação legíveis sem alterar valores de formulário.
- Administração: introduz orientação de tarefa e clarifica que recursos registados dependem do serviço responsável.
- Recursos: converte leituras de bytes para GiB e separa claramente valor reportado de limite guardado, mantendo o significado e os campos existentes.
- Recursos da conta: substitui a referência interna “Resource Registry v1” por uma descrição funcional e preserva o estado de leitura.

Os controlos continuam a usar os mesmos `action`, nomes de campos, métodos HTTP e rotas existentes. As mensagens e agrupamentos novos são apresentação, não autorização.

## Testes preparados

`tests/test_mc_ux_04_admin_copy.py` valida a sintaxe Jinja das vistas tocadas e protege os destinos/campos de formulário existentes. A execução pytest ficou pendente: neste ambiente, `python.exe` resolve para o stub WindowsApps, que não inicia. Uma verificação estrutural local confirmou que todos os blocos Jinja `if/for/block` das sete vistas alteradas estão equilibrados; isto não substitui o parser/runtime Jinja. Lista de QA manual, sem submeter alterações a dados reais:

- Abrir Dashboard, Administração, Clientes/contas, Pacotes/limites, Serviços, Recursos da conta e Utilização/limites com identidade Superadmin.
- Confirmar cartões/links só aparecem para Superadmin e que endpoints mantêm autorização de backend.
- Abrir todos os `<details>` e verificar que os formulários de pacote continuam a enviar limites existentes ao editar/criar.
- Confirmar que referências PT/EN alternam e que tema claro/escuro permanece legível.
- Validar 1440×900, 1024×768, 768×1024 e 390×844; sem overflow global, formulários utilizáveis e tabelas com rolagem interna.
- Em fixture sintética, verificar a jornada de pacote → conta/gestor → associação, sem envio de email, escrita real ou operação de servidor. Confirmar que os textos não prometem provisionamento e que a lacuna de quota global permanece explícita.

## Release candidata e publicação

A candidata está isolada nesta branch/worktree. Não houve publicação, troca de symlink, restart, escrita de base de dados nem alteração de serviço. A instrução “não publicar enquanto o Atlas publicar” foi respeitada; não é necessário inferir disponibilidade do Atlas porque esta missão termina antes do deploy. A promoção só deve ocorrer numa missão/etapa autorizada quando o Atlas não tiver uma publicação em curso, com validação das páginas e rollback do release.
