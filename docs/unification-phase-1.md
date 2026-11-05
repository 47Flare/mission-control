# Unificação do Mission Control — fase 1

## Estado e arquitetura

O backend mantém identidades administrativas (`admin_sub`) e de cliente (`client_id`, `client_sub`, `client_version`) em sessões distintas. `clients.current_client()` valida a conta ativa, o subject Google e a versão da sessão na base SQLite. As rotas de cliente continuam no espaço `/dashboard/client/`; as rotas administrativas mantêm verificações próprias e não são concedidas a clientes.

A navegação partilhada em `_nav.html` ainda apresenta conjuntos diferentes de ligações por papel. O portal de cliente existente permanece acessível e não é removido nesta fase.

## Alteração desta fase

`/dashboard/` passa a ser o ponto de entrada estável para ambos os papéis. Uma sessão de cliente é revalidada no backend e encaminhada para `/dashboard/client/`; uma sessão administrativa segue o fluxo administrativo existente. Uma sessão de cliente revogada ou desatualizada é recusada e limpa antes de qualquer encaminhamento.

Esta etapa cria um ponto de entrada comum sem expor páginas administrativas, alterar os módulos de recursos ou migrar dados/esquema.

## Próximos passos

1. Definir permissões individuais como capacidades explícitas associadas à identidade e aos recursos atribuídos, mantendo autorização no backend.
2. Construir uma navegação e visão geral comuns, com conteúdo filtrado no servidor por capacidades e associações atuais.
3. Migrar módulos gradualmente para rotas comuns; manter redirecionamentos compatíveis do portal atual até a paridade funcional e os testes de isolamento estarem demonstrados.
4. Acrescentar testes de revogação, alteração de associação, acesso cruzado e CSRF a cada módulo migrado.

Não ativar operações externas, email ou SQL nesta evolução. A publicação desta branch não é deployment.
