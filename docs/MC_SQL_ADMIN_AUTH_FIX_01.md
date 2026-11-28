# MC-SQL-ADMIN-AUTH-FIX-01

## Causa

Na release ativa `atlas-mc-customer-resources-01-346a32e-r2`, a callback
`resource_admin_authorization_live()` construía `Identity(...)` antes de chamar
`authorize_admin_subject()`. `core/standalone.py` não importava `Identity`, pelo
que a revalidação levantava `NameError`. O logger sanitizado classificava essa
exceção não mapeada como `internal_error`, em `stage=admin_authorization`.

A autorização inicial não atingia este caminho: construía o pedido com a
identidade devolvida pela sessão autenticada. Assim, a emissão podia ser aceite
e a revalidação posterior falhar.

## Correção

Importar `Identity` do contrato público Core usado pela callback. O callback
continua a verificar o Superadmin ativo, a versão da sessão, o contexto da conta
e a autorização do recurso exato em cada revalidação. Não foram alterados grants,
permissões, políticas ou estado do Plugin Manager.

## Regressão

`tests/test_standalone_resource_admin_revalidation.py` percorre a callback com
uma conta e recurso sintéticos e confirma identidade, operação e binding exato.
Os testes existentes de Resource Authorization cobrem A/B, expiração, revogação
e falha fechada.
