# Atlas SQL Signon — diagnóstico sanitizado de Origin

## Publicação DEV

- Release: `atlas-signon-origin-diagnostics-274a1d1`
- Commit: `274a1d1119802a618907185e2c4470fb36540b2f`
- CT alterado: apenas CT 47000
- Release anterior preservada: `atlas-signon-mtls-scheme-fix-272ba4d`
- SQL Manager: 0.7.1, não reinstalado
- Configuração Gateway e políticas: inalteradas

## Diagnóstico adicionado

O Core regista, no evento de criação do handoff, o ID de correlação, o target e apenas a origem sanitizada recebida. O listener Gateway regista os mesmos campos no resultado do pré-check. O estado distingue origem ausente, vazia, duplicada, inválida, diferente da allowlist, equivalente após normalização, mas não igual byte a byte, e correspondência exata.

A validação continua fail-closed e compara a origem recebida exatamente com a allowlist. A normalização serve apenas para classificar o diagnóstico; não concede autorização. Valores malformados não registam caminho, query, fragmento, userinfo ou caracteres de controlo. Cookies, corpo do POST, código de handoff, credenciais e tokens não são registados.

Comparando o evento Core e o evento Gateway com o mesmo ID, é possível observar se a origem recebida nos dois lados diverge durante o percurso pelo proxy. A divergência, por si só, não altera a política nem identifica automaticamente qual proxy modificou o header.

## Validação e estado

- 24 testes focados de Application Gateway passaram.
- Módulo importado com a venv oficial antes da ativação.
- SHA-256 do módulo publicado: `222bd58335eccd8801bb4ed1d7e638d19e2195d3bf76e5451e10a06dd8eaa525`.
- `/core/health` HTTPS: 200.
- `/application-gateway/demo/health` HTTPS: 200.
- Core, Gateway host, Gateway proxy e broker SQL ativos.
- Backup privado: `/opt/47flare-core-standalone/private-backups/atlas-signon-origin-diagnostics-274a1d1-20261121T013231Z/`.
- 12 bases SQLite copiadas com Online Backup API; todas com `integrity_check=ok` e zero violações de foreign keys. Configuração privada e estado de release preservados.
- `rollback.sh` com modo 0700 aponta à release anterior e reinicia apenas Core standalone e Gateway host.

Ainda é necessária uma nova tentativa pelo botão no Dashboard para correlacionar os eventos Core/Gateway e identificar a causa concreta. Até essa tentativa, não se altera a allowlist, o proxy, o CSRF ou qualquer política de segurança. A abertura do phpMyAdmin e a consulta SQL real continuam por validar.
