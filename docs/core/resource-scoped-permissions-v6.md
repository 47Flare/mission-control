# Core Admin schema v6: permissões tipadas por recurso

O schema Core Admin v6 acrescenta `resource_type` às tabelas de concessões
individuais e passa a usar `(user_id, account_id, capability, resource_type,
resource_id)` como chave. `('*', '*')` continua a representar uma concessão à
conta inteira.

## Migração

`AdministrationStore.initialize_schema()` aplica a alteração dentro da sua
transação `BEGIN IMMEDIATE`. As tabelas v5 são reconstruídas, as colunas e o
histórico existentes são copiados e o número de versão só avança depois da
migração e de `PRAGMA foreign_key_check` concluírem sem erros. A operação pode
ser repetida. Uma falha reverte a transação completa.

Concessões v5 a `servers:view` com um recurso específico passam para o tipo
`servers`. Âmbitos de conta inteira permanecem `('*', '*')`. Concessões de
plugins com ID específico não contêm informação suficiente para inferir o tipo;
são preservadas como `legacy-untyped` e não autorizam acessos. O Superadmin
pode revogá-las; a nova concessão exige um tipo e um resolvedor de propriedade
confiável.

## Resolvedores

O Core resolve `servers` diretamente em `core_servers` e `services` em
`core_account_services` (apenas associações não suspensas nem terminadas).
Outros tipos só são
aceites quando a composição host injeta um callback confiável em
`AdministrationStore(resource_resolvers=...)` ou em
`create_standalone_app(resource_resolvers=...)`. O callback recebe o ID opaco e
tem de devolver `ResourceContext` correspondente ao mesmo tipo e ID, com conta
proprietária e estado ativo. Exceções, tipos não registados, valores incoerentes
ou recursos inativos falham fechados. A UI não pode registar resolvedores.

Chamadas de autorização com recurso devem preservar `resource_type` através de
`AuthorizationRequest.resource_context`; o Core volta a resolver a propriedade
e não confia em IDs ou proprietários enviados pelo browser. As delegações
existentes continuam limitadas ao âmbito da conta inteira.

## Compatibilidade e rollback

O código anterior ao schema v6 exige exatamente schema v5 e não é compatível
com o novo esquema. Após aplicar v6, não se deve voltar a iniciar diretamente
uma release antiga contra a mesma SQLite. Um rollback de código exige uma
release de compatibilidade que compreenda v6 ou uma restauração coordenada do
backup, depois de avaliar as escritas posteriores. Não se deve restaurar uma
base antiga sobre dados mais recentes sem reconciliação explícita.

Esta alteração não liga transportes, plugins ou workers operacionais. Os
testes de migração utilizam exclusivamente SQLite sintética.
