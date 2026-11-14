# Servers Manager S03 — implementação e contratos

Estado: implementado na branch `feature/servers-manager`, sobre o HEAD S02 `2269786c017a3c7234c5f13cbeef1a884299a365`. Compatibilidade verificada contra os snapshots oficiais disponíveis no fetch de 2026-11-14; a wheel 1.2.0 foi construída e validada numa venv limpa. Não instalada no Atlas DEV nesta missão.

## Referências de contrato

- Plugin Contract v1.0.
- Core API 1.1.0.
- SDK oficial da branch `feature/atlas-admin-plugin-contracts`, commit `c833ac3c9d2044dc19c70b726329209682408dad`.
- Resource Registry v1 da branch `feature/atlas-resource-registry`, commit `b4f8953859c07d23e61e5b9ad8b62e03b478a03f`.
- Plugin S02 de partida `feature/servers-manager`, commit `2269786c017a3c7234c5f13cbeef1a884299a365`.

O parser permite tipos comuns `hosting` e `site`, e permite relações namespaced cujo tipo de origem pertence ao plugin. O Registry só cria relações declaradas pelo fornecedor da origem; valida recurso/serviço ativo e mesma conta; `unrelate` revoga por ID. Não existe revogação em cascata, portanto a outbox do plugin guardará relação e recurso separadamente.

## Modelo aditivo implementado

Schema SQLite 3, sem alteração às tabelas S01/S02:

- `hostings` e `hosting_accounts` para alojamento, tipo livre, estado, ambiente, descrição, host único (`server`, `virtual_machine` ou `container`) e associações explícitas.
- `hosting_registry_refs`, `hosting_registry_relations`, `hosting_registry_outbox` para checkpoint e sincronização account-scoped.
- `sites` e `site_accounts` para aplicação opcional, alojamento principal, estado, ambiente, descrição e associações explícitas.
- `site_registry_refs`, `site_registry_relations`, `site_registry_outbox` para publicação/relação/revogação recuperáveis.

Índices e chaves estrangeiras locais protegem as relações dentro da SQLite do plugin. A referência ao host reutiliza os IDs estáveis S01/S02; site referencia hosting local. As contas de hosting têm de ser subset das contas autorizadas do host e as contas de site subset das contas autorizadas do hosting. Não há herança, sincronização, cascata ou cópia de contas.

## Resource Registry

Novos tipos globais: `hosting` e `site`. Relações namespaced, host para hosting e hosting para site:

- `servers-manager.server.hosts_hosting` (`server` → `hosting`).
- `servers-manager.virtual_machine.hosts_hosting` (`virtual_machine` → `hosting`).
- `servers-manager.container.hosts_hosting` (`container` → `hosting`).
- `servers-manager.hosting.contains_site` (`hosting` → `site`).

Metadados mínimos: hosting (`name`, `hosting_type`, `environment`, `status`); site (`name`, `application_type`, `environment`, `status`). Descrição, IDs privados, paths, credenciais, endpoints e domínios não são publicados. Usa `resolve_service_id("servers-manager.inventory", context=...)`, `register`, `relate`, `unrelate` e `invalidate` por conta.

## Integridade e ciclo de vida

- Recusar host/alojamento inexistente, inativo, de tipo incompatível ou sem associação à conta selecionada.
- Recusar remover/inativar/arquivar host ou hosting enquanto houver dependentes ativos nessa conta; não apagar filhos automaticamente.
- Permitir vários alojamentos por host e vários sites por alojamento.
- Ao mudar host/alojamento principal, revogar a relação antiga e criar a nova através do outbox. Ao arquivar/remover associação, revogar primeiro relação, depois o recurso.
- A recuperação publica servidores → instâncias → alojamentos → sites e revoga sites → alojamentos → instâncias → servidores.

## Interface e testes

As páginas foram adicionadas ao Dashboard existente, com PT/EN, responsividade, seleção de contas pelo diretório oficial e hosts/alojamentos ativos. Cada rota mantém política Core, verificação Superadmin no backend e CSRF nos POST. O nome do parâmetro de rota é `hosting_key`: `hosting_id` é reservado pelo guard do Core para o contexto de alojamentos do host. Os testes Registry usam `AdministrationStore`, `SuperadminAccountContextResolver`, `SuperadminAccountDirectory` e `SQLiteResourceRegistry` dos checkouts oficiais `c833ac3`/`b4f8953`; não usam os patches locais da antiga worktree de teste.

O schema avança para a versão 3 de forma aditiva a partir de S01 e S02. Cobertura S03 inclui migração S02→S03, persistência após reabertura, conta subset sem herança, parent inválido/inativo, UI create/edit/archive, CSRF, isolamento e revogação individual por conta. Alojamento não pode ser arquivado ou perder a associação de uma conta enquanto referências ou relações dos seus sites estiverem publicadas nessa conta; primeiro se reconciliam as revogações dos sites.

## Compatibilidade Domainer

Não haverá dependência nem leitura do Domainer. O inventário conservará UUIDs próprios. Uma migração futura pode criar um mapeamento one-off `sistema_origem + HostingRegistry/HostingAssignment ID → hosting UUID`, preservando o ID antigo como referência externa apenas durante a transferência. Nenhum campo/sync legado será implementado na S03.
