# Core Customer Experience Contract v1

**Escopo:** padrões de apresentação partilhados pelo Mission Control para interfaces de cliente. Não substitui autorização, contratos de plugin ou lógica de negócio. **Referência de implementação:** Core API 1.1.0 / Plugin Contract 1.0, Resource Registry v1.

## Fronteiras de interface

- **Cliente:** vê recursos da conta selecionada, serviços ativos e ações que estão realmente habilitadas para a sua permission e entitlement. Nunca mostra IDs de plugins, grants, entitlements, catálogos, filas, workers ou a separação entre dados locais/remotos.
- **Administração:** gestão de contas, associação e operações privilegiadas com motivo, confirmação e auditoria. Não deve aparecer como ferramenta do cliente.
- **Diagnóstico:** telemetria, inventários técnicos, endpoints, estado de integração e explicações de implementação ficam numa área administrativa ou de suporte.
- Uma rota registada não prova que o produto esteja funcional. As interfaces do cliente não usam rótulos como “interface disponível” para sugerir capacidade operacional. Descrições declaram o que o utilizador consegue realmente consultar ou gerir.

## Recursos e serviços

- A conta Core e as associações ativas do Resource Registry determinam a pertença e o fornecedor. Os plugins continuam a ser autoridades do seu domínio de negócio.
- Para domínios, o Core projeta as associações ativas do Registry na lista única da conta. Plugins podem declarar `domain_key` num tipo Resource Registry para indicar o campo `string` canónico; tipos antigos `domain` continuam a usar `fqdn`. O Core não cria cópias de relações por plugin nem concede acesso por essa declaração.
- A interface só apresenta recursos do contexto de conta validado, com fornecedor/época e serviço ainda ativos. Metadata fora da chave estritamente projetada e referências externas nunca são apresentadas.
- Cada plugin conserva operações, validações de fornecedor, limites, autorização funcional e comportamento de falha próprios. O Core não centraliza lógica Maily ou de outro produto.

## Padrões visuais e textuais

- Usar nomes e descrições concretos, PT-PT e EN, por `data-pt`/`data-en`; evitar transliterar códigos de erro. Mensagens são curtas, explicam o próximo passo e nunca incluem exceções, tokens ou identificadores internos.
- Listas usam tabelas com cabeçalhos, linhas vazias explícitas, estado acessível e scroll horizontal/responsivo em ecrãs estreitos. Formulários associam labels aos controlos, preservam CSRF e mostram erros junto ao campo/ação.
- Ações contextuais são rotuladas, agrupadas e confirmam operações destrutivas com o recurso exato. Sucesso só é mostrado depois de validação de leitura posterior no sistema de origem.
- Datas são apresentadas no fuso Europe/Lisbon com formato local; armazenamento usa unidades IEC (`KiB`, `MiB`, `GiB`) e separador decimal da língua; valores ausentes ou não confirmados usam “—”/“Por confirmar”, nunca zero inventado.
- Estados usam linguagem comum (`Ativo`, `Pendente`, `Suspenso`, `Temporariamente indisponível`, `Por confirmar`). Não expor estado de worker, plugin, lease, entitlement ou catálogo.
- O layout é mobile-first, sem largura mínima que cause corte da página; tabelas isolam o scroll, controlos têm foco visível e menus de navegação abertos funcionam como diálogo curto com saída por clique exterior/Escape.
- Elementos comuns estão em `templates/client_base.html`, `templates/_nav.html` e nos helpers neutros `core/customer_ui.py`. Plugins devem reutilizar estes padrões sem depender da apresentação de outro plugin.

## Segurança e operação

Todas as ações continuam a passar por sessão Core, conta selecionada, autorização, entitlement, CSRF, auditoria, idempotência e validação no fornecedor conforme o contrato da operação. Uma página read-only não declara que uma ação de escrita está disponível. Os testes usam contas e fornecedores sintéticos; validação destrutiva exige laboratório.
