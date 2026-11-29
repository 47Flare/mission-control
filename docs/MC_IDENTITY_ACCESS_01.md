# MC-IDENTITY-ACCESS-01 — Centro de identidades na ficha de cliente

## Estado e reutilização

A publicação-base `atlas-customer-access-functional-02-b93c49a` já continha o ciclo normal de convites, recuperação, métodos Google, sessão individual/global, suspensão da associação, auditoria e permissões. Esta alteração estende essa implementação sem introduzir outro schema de identidade nem uma segunda tabela de associação.

## Alterações desta integração

- A ativação manual só é oferecida e aceite para identidade cliente pendente, com credenciais existentes, associação ativa à conta selecionada e evidência de email verificado através de associação Google verificada ou convite de ativação consumido. Não cria credenciais, métodos nem permissões.
- O Superadmin pode exigir alteração de password local. A operação reutiliza `must_change_password`, incrementa o epoch de sessão e termina as sessões anteriores; não se aplica a identidades apenas Google.
- A ficha mostra estado de email verificado, métodos, validade do convite e último acesso.
- O histórico apresenta eventos de identidade e os eventos de associação/permissões apenas para a conta selecionada. A resposta contém apenas data e tipo de evento.
- As concessões individuais mostram o resultado efetivo calculado pelo Core para cada âmbito; os botões de revogação continuam a enviar o âmbito exato.

## Segurança e auditoria

As operações usam as rotas Superadmin existentes, CSRF, verificações do backend e transações SQLite. Suspender uma associação continua a afetar apenas essa conta. A ativação revalida o estado no backend. A exigência de nova password incrementa o epoch e preserva o mecanismo normal de alteração. As ações usam a auditoria administrativa existente; nenhuma password, token, cookie ou subject OAuth é exibido.

## Validação

Testes com identidades sintéticas cobrem ativação verificada e recusa não verificada, exigência de password e revogação de sessões, histórico filtrado por conta e resultado efetivo de grants por recurso. Os testes de convite, recuperação, Google e jornada de cliente permanecem aprovados. A operação de SMTP real não foi repetida nesta missão.
