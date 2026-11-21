# Atlas SQL Signon — correção do scheme HTTPS no listener mTLS

## Publicação DEV

- Release: `atlas-signon-mtls-scheme-fix-272ba4d`
- Código: commit `272ba4d1e73c7b1ffbb14a4b37033af09c16a30e`
- Branch: `atlas/signon-400-diagnosis-20261120`
- Release anterior preservada: `atlas-signon-shared-host-fix-3b75be7`
- CT alterado: apenas CT 47000
- SQL Manager mantido: 0.7.1

## Causa confirmada

O pedido mais recente teve ID de correlação `925a51be934f8aac13eff387`. A auditoria Core registou `handoff_created` com método POST para `sql-manager.database`. O Gateway respondeu `gateway_https_required`. Não houve exchange mTLS nem `handoff_redeemed`.

`create_mtls_server()` criava primeiro um servidor Werkzeug sem TLS e depois envolvia apenas o socket num `SSLContext`. A ligação de rede usava TLS/mTLS, mas o ambiente WSGI continuava com `wsgi.url_scheme=http`; o pré-check do handoff recusava corretamente o pedido. O mesmo motivo apareceu no pedido anterior `ba885a037ea3ad48254fc964`.

O handler correto e o target SQL foram selecionados. A validação do scheme falhou antes das verificações subsequentes de Origin e formato do código; os valores do token não foram consultados nem registados. A proteção de utilização única não foi alterada.

## Correção

O servidor Werkzeug agora é criado com o `SSLContext` mTLS desde o início. Assim, o WSGI recebe `wsgi.url_scheme=https` enquanto a validação de certificado cliente e a allowlist por fingerprint permanecem ativas.

## Validação e rollback

- 45 testes focados passaram. A regressão consulta `request.scheme` através de um listener mTLS e exige `https`; os testes de certificados autorizados, não autorizados e ausentes continuam incluídos.
- Preflight real passou; SQL Manager 0.7.1 Desired/Applied ativo, composição `57724bc4d657437e8eb8eb17845a33d3`.
- `/core/health` HTTPS 200; `/application-gateway/demo/health` HTTPS 200; unidades Core e Gateway ativas.
- Backup privado: `/opt/47flare-core-standalone/private-backups/atlas-signon-mtls-scheme-fix-20261121T005916Z/`. Seis SQLite copiadas pela API Online Backup, todas com `integrity_check=ok` e zero violações de foreign keys.
- `rollback.sh` no backup, modo `0700`, validado com `bash -n`; aponta à release anterior e não foi executado.

Não houve abertura real do phpMyAdmin nem consulta SELECT após a publicação. A validação do formato e consumo do código de utilização única ocorrerá apenas quando o próximo clique avançar até ao exchange.
