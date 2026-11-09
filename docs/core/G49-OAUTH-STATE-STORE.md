# G49 — store persistente de OAuth state no Core

## API

`SQLiteOAuthStateStore(connection_factory, *, clock=None, max_age_seconds=300)`
recebe uma factory que devolve uma ligação SQLite. A construção é inerte: não
abre a base nem prepara schema. O host controla o lifecycle e pode chamar
`prepare_schema()` explicitamente após rever o destino. Os testes fazem-no apenas
em SQLite temporária sintética.

O adapter de persistência expõe:

```text
store(state, nonce, binding_id, *, expires_at=None) -> None
consume(state, binding_id) -> OAuthStateConsumeResult
discard(state, binding_id) -> bool
```

O wrapper `FlaskSessionBoundOAuthStateStore` mantém um binding aleatório por
digest de state na sessão Flask. Fluxos iniciados em abas diferentes coexistem;
consumir ou descartar um fluxo remove apenas a respetiva associação. Uma sessão
sem o binding correcto não consome o state persistido. O wrapper adapta o
contrato `store(state, nonce)` / `consume(state)` de Core, mas não está integrado
em `auth.py` nem selecionado por qualquer configuração operacional.

Os digests SHA-256 de state e binding são persistidos; nonce fica persistido
para validação pelo provider. State inválido, replay, binding errado e expiração
resultam em rejeição. Indisponibilidade e erros SQLite são exceções técnicas e
devem ser convertidos pelo chamador em falha fechada e mensagem sanitizada.
Operações de escrita e consumo iniciam `BEGIN IMMEDIATE`, e o consumo valida,
remove e confirma dentro da mesma transação.

## Limites

A entrega não altera `SQLiteLabOAuthStateStore`, `core/oauth.py`, `auth.py`, a
configuração operacional ou qualquer migration. Não houve acesso à base real,
Google, serviços partilhados ou publicação. SQLite local dá serialização entre
processos que partilham o mesmo ficheiro; não define HA ou coordenação entre
máquinas. A política de armazenamento/cifragem do nonce e a configuração da
connection factory pertencem ao host e carecem de decisão antes de integração.
