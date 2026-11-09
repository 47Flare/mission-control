# G57 — Fábrica de ligação Core para preferências

## Estado

- Base congelada G56: `642c2649ff36954d08b04645a34697b77b66c29c` (`integration/g56-continuum`).
- Branch G57: `integration/g57-continuum`.
- O relatório e o manifesto ficam incluídos no commit final desta branch; consultar o HEAD Git para o SHA completo, que não é repetido dentro do próprio relatório.
- A candidata é exclusivamente de desenvolvimento e laboratório. Não houve acesso a bases operacionais, serviços, CTs, credenciais ou dados de clientes.

## Objetivo e alteração

G56 tinha um `DashboardPreferencesStore` substituível, mas a composição por omissão ainda fornecia `clients.connect`. G57 moveu a criação da ligação para uma factory Core com ligação tardia à configuração Flask `CLIENTS_DB`. A composição deixa de importar ou chamar diretamente `clients.connect`; o store e a façade de compatibilidade continuam a operar sobre o mesmo ficheiro SQLite e as tabelas existentes.

A factory aplica `sqlite3.Row`, `foreign_keys=ON` e `busy_timeout=10000`, com commit normal, rollback por exceção e fecho da ligação. Não abre ligações ao construir o store, não cria tabelas, não executa DDL, não migra dados e não muda o schema.

## Adaptação da integração

O commit de origem Nexus usava URI SQLite `mode=rw`. O audit hook G9.3 rejeitou essa URI, provocando 12 falhas e 5 erros na primeira suite integrada. A integração manteve a verificação `Path.is_file()` e passou a abrir o caminho absoluto resolvido com `sqlite3.connect`, forma aceite pela política G9.3. A suite completa foi repetida no estado de trabalho adaptado e passou.

Limite: `Path.is_file()` seguido de `sqlite3.connect()` não é uma operação atómica. Existe uma janela teórica de corrida entre a validação e a abertura; não se declara proteção race-proof equivalente a `mode=rw`. O caminho é configuração do host, não dado do pedido. A integração mantém o mesmo `CLIENTS_DB` e não prova independência física da persistência legacy.

## Entregas e proveniência

- Inter: composição da factory e teste de wiring; commit `30ea50264483c212bdeb2533a8ec9f8a17e6cf78`.
- Nexus: factory SQLite, adapters e teste de compatibilidade; origem `fd98164e327f0a87ba090451b59e05c7106feb29`, integrada seletivamente.
- Aegis: testes de caminho inválido, ausência de criação de schema e rollback; origem `c4ad9f65d538d5c4ab5696164c2dac3489461505`, integrada seletivamente.
- Prism: comparação do contrato de ligação; origem `3ae4e490cd34382f9e597d1cb6413706cdfdab24`, integrada seletivamente.
- Os hashes de origem, blobs e conteúdos finais constam do manifesto G57. O código da factory foi adaptado na integração por compatibilidade G9.3; não é byte-idêntico ao blob Nexus.

## Validação

- Testes dirigidos Nexus: 17 aprovados na worktree Nexus.
- Testes Aegis: 3 aprovados contra a implementação integrada.
- Testes Prism: 2/2 aprovados depois de a factory Nexus ficar disponível.
- Suite central `dev/test.ps1`, no estado de trabalho após a adaptação: 887 executados, 870 aprovados, 17 ignorados, 0 falhas e 0 erros.
- `git diff --check`: aprovado.
- Os 17 ignorados não contam como aprovados: 10 testes Linux Engine/Filer e 7 testes legacy Email.
- O runner G9.3 usou SQLite temporária e bloqueios de rede/processos; nenhum serviço externo foi contactado.

## Limites e continuidade

G57 remove uma dependência direta de chamada/import no caminho default da composição. Não remove a dependência física do mesmo `CLIENTS_DB`, schema ou formato de dados legacy. A igualdade de contrato de ligação e os testes sintéticos não demonstram migração, independência operacional, paridade completa ou prontidão de publicação.

O candidato deve ser congelado e enviado a Seth para auditoria read-only. A próxima fatia funcional proposta é a jornada completa de cliente através do bootstrap modular normal; deve partir do SHA final G57 em worktrees separadas e usar exclusivamente identidade, alojamentos e serviços sintéticos.
