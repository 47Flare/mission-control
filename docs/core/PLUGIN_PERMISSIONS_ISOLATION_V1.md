# Permissões e isolamento de plugins v1.0

## Autoridades

O Core é a única autoridade para identidade, sessão, conta ativa e decisão de autorização. O plugin executa a lógica funcional e decide como operar sobre os seus recursos depois da autorização Core. Não implemente outro login, sessão, role ou permission engine no plugin.

## Níveis distintos

1. **Feature:** chave funcional anunciada pelo manifesto e usada na oferta de pacote.
2. **Permission/capability:** chave `plugin-id:action` declarada no manifesto e registada nas rotas/ações que a usam.
3. **Entitlement:** teto contratado pela versão de pacote associada à conta.
4. **Grant individual:** atribuição Core explícita a um utilizador associado à conta.
5. **Override:** regra administrativa adicional; `deny` prevalece. `allow` não cria grant individual nem ultrapassa entitlement.
6. **Service:** associação de catálogo a uma conta; não autoriza uma operação nem provisiona um recurso.

Uma permissão vazia é válida. Uma rota privada sem permissão própria tem de usar a política `core:authenticated`, ter identidade e conta ativa e limitar-se a operações que qualquer membro dessa conta pode realizar. Não use esta política para administração, leitura de todos os registos ou escrita privilegiada.

## Verificação por pedido

Para cada endpoint/ação, verificar no backend:

- identidade autenticada e estado ativo;
- conta selecionada derivada no servidor;
- associação e papel nessa conta;
- capacidade declarada e plugin ativo/compatível na composição;
- entitlement do pacote, quando aplicável;
- grant individual não revogado e overrides, com `deny` prioritário;
- propriedade do recurso dentro da conta autorizada;
- CSRF para métodos não seguros.

Não aceites `account_id`, `owner_id`, `permission`, `role` nem `plugin_id` como prova de autorização só porque vieram do URL, JSON ou manifesto. O Core valida políticas de rota; o plugin ainda tem de verificar que o recurso pertence ao contexto autorizado antes de devolver ou alterar dados.

## Portas e dados entre plugins

O host injeta portas por `CoreServices.plugin_ports` e seleciona chaves em `PluginSource.port_keys`. O manager entrega só as chaves aprovadas para aquele plugin, com mappings/listas imutáveis. Uma porta deve ser uma API tipada e limitada a operações/contextos necessários, não uma ligação livre à base Core nem um mapa com dados de todos os plugins.

Este isolamento é de capacidade acidental e composição, não uma fronteira contra código Python malicioso. Todos os packages ativados têm de ser revistos e confiáveis; executam no processo Core. Não acedas a módulos, caminhos, tabelas ou portas de outro plugin por import ou introspeção.

Ainda não há contrato uniforme de persistência plugin-owned. Dados devem ficar numa store dedicada ao plugin e account scope, fornecida pelo host ou aprovada separadamente. Nunca misturar dados do plugin com tabelas de identidade/admin Core. Em falta de adapter, a funcionalidade deve ficar desativada.

O Resource Registry v1 é um índice de descoberta, não um substituto dessa persistência. A composição entrega `context.resources` com o ID do fornecedor vinculado; o host aprova separadamente os tipos/relações legíveis. `discover`, `get` e `related` usam o `ClientContext` resolvido pelo servidor, exigem uma permission declarada pelo plugin consumidor e voltam a chamar o autorizador Core por recurso. A consulta não recebe `account_id` do plugin/browser. Para registar, o fornecedor tem de provar associação de serviço ativa na conta; para relacionar, tem de possuir o recurso de origem e o alvo tem de ser ativo na mesma conta. Ver [PLUGIN_RESOURCE_DISCOVERY.md](PLUGIN_RESOURCE_DISCOVERY.md).

## Revogação e estados

O Core volta a autorizar cada pedido. Revogar grant impede novas operações. Uma operação longa revalida antes de efeitos e antes de publicar resultados. Não é possível retirar bytes após uma resposta HTTP já iniciada.

Desativação ou remoção requer composição nova. Grants das permissões do plugin são revogados antes de aplicar a alteração; histórico de auditoria e dados do plugin permanecem. Reinstalar não restaura grants. Se não houver revogador para um plugin com permissões, a operação falha fechada.

## Casos negativos obrigatórios

- conta A tenta usar ID de recurso da conta B;
- cliente ativo sem associação, associação suspensa ou conta inativa;
- grant revogado entre listagem e mutação;
- `deny` coexistente com grant ou entitlement;
- plugin ausente, inativo, incompatível ou com dependência indisponível;
- pedido sem CSRF ou com token de outra sessão;
- contexto/porta necessária não fornecidos;
- navegação/cartão visível mas pedido direto recusado.

Referência de execução: `PLUGIN_CONTRACT_V1.md`; checklist completa: `PLUGIN_MIGRATION_GUIDE_V1.md`.
