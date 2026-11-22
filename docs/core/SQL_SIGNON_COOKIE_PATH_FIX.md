# SQL Signon: remapeamento do caminho do cookie

## Sintoma e causa

No target `sql-manager.database.write`, o phpMyAdmin/Signon emitia o cookie
`AtlasPmaSignon` com o caminho canónico configurado para o target irmão de
leitura (`/application-gateway/sql-manager`). O proxy acrescentava o prefixo
de escrita ao caminho, produzindo um caminho duplicado que não abrangia
`/application-gateway/sql-manager-write/atlas-signon/signon_login.php`.
Assim, o browser não enviava a sessão PHP ao POST do Signon. O handler falhava
fechado com HTTP 400 por não encontrar a sessão/CSRF/principals esperados.

## Correção

Ao receber um `Set-Cookie` cujo `Path` não corresponde ao target ativo, o
Gateway tenta primeiro o remapeamento de sibling path já utilizado para
redirects. Só remapeia quando o target irmão está configurado com a mesma
origem e o mesmo upstream. Se não for um sibling conhecido, conserva o
comportamento seguro anterior de prefixar o caminho no target ativo.

Os atributos `Secure`, `HttpOnly` e `SameSite` são preservados. Não se alteram
CSRF, CSP, autorização, mTLS, binding da sessão nem handoff de utilização
única.

## Regressão

O teste HTTP do Gateway inicia uma sessão no target de escrita, recebe um
cookie com o caminho canónico do target de leitura e confirma que:

- o caminho publicado fica limitado ao mount de escrita;
- os atributos do cookie persistem;
- um pedido posterior ao SignonScript contém o cookie.

## Rollback

Reverter o commit desta correção ou apontar a release DEV para a release
anterior preservada. O SQL Manager, o broker e o phpMyAdmin não são alterados.

