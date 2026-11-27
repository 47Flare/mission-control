# MC-SERVERS-OPERATIONS-01 — validação do fluxo de associações

## Compatibilidade

Versão candidata 1.5.3, compatível com Plugin Contract v1.0, Core API 1.1.0, Resource Registry v1 e portas aprovadas `core.account_directory` / `core.account_context`. O plugin continua a ser a autoridade do inventário; a lista de contas vem do diretório ativo do Core e não é persistida localmente.

## Leitura DEV

Em 27-11-2026 foram consultadas, sem submissões, as páginas administrativas autenticadas do Dashboard DEV. O inventário visível contém 2 servidores, 3 instâncias, 3 alojamentos, 5 sites, 3 diretórios, 2 serviços de bases de dados e 4 bases individuais. Os registos visíveis são fixtures sintéticas. Foram observados vínculos explícitos de conta em alojamentos, sites, serviços e bases, incluindo um servidor partilhado com recursos dependentes atribuídos separadamente a duas contas.

As listagens mostravam `synced` nos recursos consultados e não foram observadas pendências no resumo. Esse estado representa a outbox local sem tarefas pendentes; não é uma leitura administrativa global de cada linha do Registry. Não houve criação, edição, arquivo, migração ou qualquer operação remota no DEV.

## Alterações locais

- Os formulários de alojamento/site explicam que cada conta tem de estar associada ao anfitrião/alojamento selecionado.
- Os formulários de serviço/base de dados explicam o escopo do anfitrião, serviço principal e sites associados.
- Listagens e detalhes de alojamentos, sites e recursos de bases de dados convertem IDs em etiquetas atuais do diretório Core (`nome (id)`); IDs sem correspondência ativa continuam visíveis como fallback.
- O backend continua a validar associação ativa e coerência de contas/pais antes de persistir e sincronizar. Não se alteram esquema SQLite, contratos, permissões, recursos ou relações do Registry.

## Testes sintéticos

`tests/test_servers_manager.py` valida criação/edição/arquivo e CSRF nas páginas administrativas, rejeita associações de conta incompatíveis com o anfitrião/alojamento, verifica os rótulos servidos pelo diretório oficial e cobre isolamento entre contas, publicação/atualização/revogação e descoberta pelo Registry de testes do Core. Suite do plugin: 44 testes aprovados.

## Limites

O Registry v1 é uma API Python in-process e não dispõe de uma API REST para listagem global. A extensão Administrative Read Context v1 permite leitura contextual de uma conta através de `context.resources`, mas requer autorização `admin:accounts:view`, porta de contexto e scopes tipo/relação aprovados pelo host; não é necessária para o fluxo de escrita/publicação do Servers Manager. A confirmação em DEV mantém-se separada dos testes locais e não foi feita escrita real no inventário.
