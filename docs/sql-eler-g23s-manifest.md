# Manifesto de integração seletiva — G23-S

## Commit de origem da branch

- Base SQL-Eler: `50d2c6cf44520cf9efeb5663e9d3eb2f2f3bea53` (browser sintético G21).
- Central consultada em leitura: `4448a51a23c942fddd443e2da7be425a5fe39ede`.

## Ficheiros desta entrega

- `database_core_authorization.py` — ponte para as APIs atuais do Core; não altera Core.
- `database_read_service.py` — extensão SQL para adapter por pedido, revalidação e auditoria fail-closed.
- `mariadb_read_provider.py` — adaptador tipado de leitura e limites; ligação recebida por injeção.
- `database_provider.py` — seleção explícita desativada por defeito, credenciais backend e montagem do serviço.
- `database_read_audit.py` — sink sanitizado para a tabela de auditoria existente.
- `tests/test_database_core_authorization.py`
- `tests/test_database_core_live_contract.py` — contrato real das APIs Core contra a SQLite temporária dos testes.
- `tests/test_database_provider.py`
- `tests/test_mariadb_read_provider.py`
- `tests/test_database_read_gateway.py`
- `tests/test_database_read_audit.py`
- `docs/sql-eler-g23s.md`
- `docs/sql-eler-g23s-manifest.md`

## Exclusões deliberadas

Sem alterações a `auth.py`, `clients.py`, `databases.py`, `hosting.py`, `tool_catalog.py`, templates, rotas Core ou migrations. Sem drivers/vendor, ficheiros secretos, dados reais, ligações externas ou alterações à central. `lab_database_routes.py` e o browser G21 não são registados pela aplicação principal.

## Ordem de revisão futura

1. Rever o contrato do adaptador Core e o callback Superadmin (se vier a ser usado).
2. Rever configuração protegida, permissões do ficheiro e grants SQL de leitura.
3. Executar testes com PyMySQL instalado num ambiente isolado, sem servidor.
4. Só depois planear uma rota operacional separada e pedir autorização de ativação.
