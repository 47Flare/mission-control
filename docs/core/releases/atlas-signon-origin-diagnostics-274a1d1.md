# Atlas SQL Signon — diagnóstico sanitizado de Origin

## Publicação DEV

- Releases: `atlas-signon-origin-diagnostics-274a1d1`, seguida de `atlas-signon-origin-diagnostics-136c4cc`
- Commits: `274a1d1119802a618907185e2c4470fb36540b2f`, `136c4cc` (`a0ac41861d3900e7f7c2b95c3728a2e860a87154c3d422c6eb1df6c742f148e4` é o SHA-256 do módulo ativo)
- CT alterado: apenas CT 47000
- Release anterior preservada: `atlas-signon-mtls-scheme-fix-272ba4d`
- SQL Manager: 0.7.1, não reinstalado
- Configuração Gateway e políticas: inalteradas

## Diagnóstico adicionado

O Core regista, no evento de criação do handoff, o ID de correlação, o target e apenas a origem sanitizada recebida. O listener Gateway regista os mesmos campos no resultado do pré-check. O estado distingue origem ausente, vazia, duplicada, inválida, opaca (`null`), diferente da allowlist, equivalente após normalização, mas não igual byte a byte, e correspondência exata.

A validação continua fail-closed e compara a origem recebida exatamente com a allowlist. A normalização serve apenas para classificar o diagnóstico; não concede autorização. Valores malformados não registam caminho, query, fragmento, userinfo ou caracteres de controlo. Cookies, corpo do POST, código de handoff, credenciais e tokens não são registados.

Comparando o evento Core e o evento Gateway com o mesmo ID, é possível observar se a origem recebida nos dois lados diverge durante o percurso pelo proxy. A divergência, por si só, não altera a política nem identifica automaticamente qual proxy modificou o header. O evento Core é emitido em nível warning para continuar visível no logger do runtime sem baixar o nível global da aplicação.

## Validação e estado

- 24 testes focados de Application Gateway passaram após as duas alterações de diagnóstico.
- Módulo importado com a venv oficial antes da ativação.
- SHA-256 do módulo final publicado: `a0ac41861d3900e7f7c2b95c3728a2e860a87154c3d422c6eb1df6c742f148e4`.
- `/core/health` HTTPS: 200.
- `/application-gateway/demo/health` HTTPS: 200.
- Core, Gateway host, Gateway proxy e broker SQL ativos.
- Backups privados: `/opt/47flare-core-standalone/private-backups/atlas-signon-origin-diagnostics-274a1d1-20261121T013231Z/` e `/opt/47flare-core-standalone/private-backups/atlas-signon-origin-diagnostics-136c4cc-20261121T014126Z/`.
- Em cada publicação, 12 bases SQLite foram copiadas com Online Backup API; todas passaram `integrity_check=ok` e tiveram zero violações de foreign keys. Configuração privada e estado de release foram preservados.
- `rollback.sh` com modo 0700 aponta à release anterior de cada publicação e reinicia Core standalone, Gateway host e Gateway proxy.

Uma tentativa após a primeira instrumentação, mas antes de reiniciar o processo Gateway proxy, foi tratada pelo processo antigo: ID `bfca4afe52c662c56402d7e1`, rejeição `gateway_launch_origin_rejected`, sem campo de origem. A tentativa após o reinício do proxy teve ID `ef7fa0f63776de8d4f5aa3d8`, motivo `gateway_launch_origin_invalid` e `origin_state=invalid`, mas ocorreu antes de publicar o refinamento que distingue `null` e regista a origem sanitizada também no Core. Não é possível recuperar o valor original desse pedido. O proxy não tem regra explícita `Origin` encontrada na configuração Caddy lida. É necessária uma nova tentativa na release final para comparar ambos os lados; até lá, não se altera allowlist, proxy, CSRF ou qualquer política. A abertura do phpMyAdmin e a consulta SQL real continuam por validar.
