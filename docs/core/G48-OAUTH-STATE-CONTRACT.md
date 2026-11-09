# G48 — contrato provider-neutral de OAuth state

## Proposta para integração

O contrato legado `store(state, nonce)` / `consume(state)` não consegue vincular
um pedido à sessão/transação que o iniciou. G48 propõe a seguinte API para uma
store server-side injetável:

```text
store(state, nonce, binding_id, *, expires_at=None) -> None
consume(state, binding_id) -> OAuthStateConsumeResult
discard(state, binding_id) -> bool
```

O host gera `binding_id` aleatório, opaco, imprevisível e próprio de cada início;
associa-o à sessão/transação iniciadora e volta a apresentá-lo no callback apenas
depois de validar essa sessão. Não é derivado do state, email, subject ou IP. A
store persiste apenas hashes de state e binding; guarda o nonce necessário à
validação. TTL é explícito e limitado à política da store (por omissão, o momento
de gravação mais `max_age_seconds`).

`consume` usa o relógio da store (nunca uma hora fornecida pelo chamador) e devolve
`OAuthStateConsumeResult(consumed=True, nonce=...)` somente se
state, binding e prazo corresponderem, consumindo atomicamente o registo. State
desconhecido, replay, binding diferente, formato inválido ou expiração devolvem
`consumed=False, nonce=None`. Um binding incorreto não consome o pedido legítimo;
state expirado é removido. Falha técnica/indisponibilidade é exceção, nunca
REJECTED; o chamador deve falhar fechado e sanitizar como
`state_store_unavailable`. `discard` remove o registo de arranque apenas para o
binding correspondente e pode ser usado quando a criação do URL/provider falha.

## Binding de sessão/transação

O host é responsável por criar e reter o binding em contexto de sessão seguro,
protegido pelas garantias existentes de sessão/cookie e CSRF aplicáveis. No
callback, valida a continuidade dessa mesma sessão antes de chamar `consume`.
Uma sessão diferente não pode reivindicar state válido. O binding nunca é exposto
em logs, URLs, auditoria ou mensagens de erro. Esta branch não altera adapters ou
handlers; o contrato público só deve ser adotado por Forge após acordo do Inter.

## Protótipo laboratorial e provas

`SQLiteLabBoundOAuthStateStore` é isolada, injetável e usa SQLite num diretório
laboratorial sintético. `BEGIN IMMEDIATE` serializa consumidores entre processos
locais; verificação de binding/expiração e remoção decorrem na transação. A nova
tabela é distinta da store G47 para não alterar consumidores existentes.
`FlaskSessionBoundOAuthStateStore` adapta a interface legacy `store/consume` ao
backend bound: cria binding aleatório por início, guarda-o na sessão Flask sob uma
chave derivada do hash do state e remove-o em consumo/rejeição. Falha técnica da
store propaga-se ao `CoreOAuthFlow`, que converte em erro sanitizado. O adapter é
opcional e não é ligado à composição operacional.

Os testes G48 usam processos Windows `spawn`, SQLite temporária, provider/Core
falsos, state/nonce/binding sintéticos e relógio controlado. Incluem callbacks
concorrentes através do `CoreOAuthFlow` e duas sessões distintas. Não contactam
Google nem serviços ou bases operacionais. A auditoria usa o sink SQLite
laboratorial existente e não contém state, nonce, code ou subject brutos.

## Limites

- A garantia é concorrência entre processos numa SQLite local partilhada. Não
  cobre múltiplas máquinas, NAS, replicação, failover, store distribuída ou
  disponibilidade operacional.
- O binding só prova continuidade se o host o criar, proteger e verificar pela
  sessão iniciadora; esta entrega não integra nem valida essa sessão.
- O nonce fica em claro na SQLite temporária de laboratório; state e binding são
  armazenados como SHA-256. Não há política de cifragem operacional definida.
- Não se prova OAuth/OIDC, criptografia do provider, revogação de sessão ou
  auditoria durável operacional. Nenhum Google real foi contactado.
