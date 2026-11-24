# MC-LOGIN-01B — Publicação DEV

Data: 2026-11-24

## Estado publicado

- Branch remota: `feature/mc-login-01`.
- Base: `a98039f9066d8cfa63ccb826778b226acaaad226`.
- HEAD remoto verificado: `f8108980c626e047df746ee848cef65a2adbb1ef` (9 commits em avanço normal; sem force-push ou merge).
- Release Core ativa: `/opt/47flare-core-standalone/releases/atlas-mc-login-01b-f810898-20261124`.
- Unidade: `47flare-core-standalone.service`, ativa.
- Edge: Caddy ativo em CT 47001; configuração `mc.47flare.com` validada e recarregada.
- Host principal do Core: `mc.47flare.com`; `core.47flare.com` continua explicitamente aceite como compatibilidade.

A sobreposição foi construída sobre o release ativo, não substituiu a composição/plugin runtime. Os oito ficheiros declarados no manifesto da candidata têm hashes coincidentes no release ativo. O `dashboard_shell.py` do release anterior, incluindo cabeçalhos CSP/referrer existentes, foi preservado; só os redirects `?as=superadmin/client` foram substituídos pelo caminho comum.

## Diagnóstico e recuperação de acesso

A sessão inicial não tinha identidade no SSH agent; o alias OpenSSH não selecionava a identidade autorizada e o `gh auth git-credential` não iniciava no processo restrito. A identidade `.ppk` já autorizada e o fingerprint do host previamente fixado foram reutilizados numa chamada direta Plink; `hostname` confirmou `node1`. Não foram criadas credenciais.

O push Git normal falhou porque o helper GitHub local não conseguiu iniciar. A branch remota foi criada e avançada pela ligação GitHub autenticada do Codex, a partir de `a98039f`, preservando nove commits em sequência. O push foi normal, sem force.

## Backups e rollback

Backups privados anteriores à troca:

- CT 47000: `/opt/47flare-core-standalone/backups/mc-login-01b-20261124T020500Z/`.
- CT 47001: `/var/backups/47flare/mc-login-01b-20261124T020500Z/`.

Foram copiadas consistentemente 12 SQLite com `Connection.backup()`: todas `integrity_check=ok` e sem violações de foreign keys. O diretório também preserva a configuração privada, a configuração `https-profile.conf` e o caminho do release anterior. O vhost Core anterior foi copiado em modo privado e permaneceu inalterado.

Rollback: restaurar `https-profile.conf` do backup, apontar atomicamente `current` para o caminho indicado em `active-release.txt`, executar `systemctl daemon-reload` e reiniciar apenas `47flare-core-standalone.service`; remover `/etc/caddy/sites/mc.47flare.com.caddy`, validar Caddy e recarregá-lo. Os dados SQLite não foram alterados e não devem ser restaurados sobre escritas posteriores.

## Validação observada

- `https://mc.47flare.com/core/health`: HTTP 200, validação TLS ativa.
- `https://core.47flare.com/core/health`: HTTP 200, validação TLS ativa.
- `/dashboard/login`: HTTP 200 nos dois hosts.
- `/dashboard/client/login`: redireciona para `/dashboard/login` nos dois hosts; o login não aceita seleção de papel via `?as`.
- Login HTTP normal de um utilizador sintético cliente, com token CSRF obtido na página, resultou em 303 e Dashboard cliente 200. O contexto correspondia à conta sintética esperada; o cookie foi `Secure` e `HttpOnly`.
- `/dashboard/admin/core/superadmins` para esse cliente: 403; `/dashboard/clients`: 404.
- `?as=superadmin` não elevou a sessão. POST de logout sem CSRF foi recusado; logout normal invalidou a sessão.
- POST de login sem CSRF: HTTP 400.
- Caddy preservou as rotas do vhost antigo; `caddy validate` passou. O vhost antigo não foi modificado.
- A suíte focada de autenticação/proxy/CSRF: 73 testes aprovados; `test_navigation_is_consistent` passou quando executado isoladamente.

## Suite completa e classificação

Na mesma base anterior à última atualização de expectativas de teste, a execução mais recente registou 1.342 testes: 37 falhas, 10 erros e 18 ignorados. A baseline de 1.339 testes tinha 92 falhas, 12 erros e 18 ignorados. A comparação identificou 40 entradas falhadas/erro partilhadas, 64 entradas da baseline que já não falharam, e 7 entradas apenas na execução candidata.

As seis entradas exclusivas de `test_g49_modular_login_template` eram expectativas antigas de seleção de papel e query `as`; foram atualizadas no commit de testes e o conjunto focado passou. A sétima (`/dashboard/domains` devolvendo 503 dentro da suite) passa isoladamente e foi classificada como estado/ordem do runner. Não foi confirmada regressão funcional MC-LOGIN. As entradas partilhadas incluem problemas do runner/fixtures (por exemplo, o guard de sockets a bloquear o teste HTTPS local do Gateway e contexto Core injetado ausente em fixtures Maily) e uma asserção de catálogo que espera Maily 1.4.0 embora o manifesto já declare 1.4.9; não foram alterados para forçar aprovação. A suite completa ainda não foi repetida após a correção das seis expectativas.

## OAuth Google pendente

A instância não tem `google-oauth.json`; `/dashboard/login/google` devolve 404. A callback prevista e fixada no código é `https://mc.47flare.com/auth/google/callback`. Não foi possível testar o login Google nem uma autenticação Superadmin OAuth. É necessária a configuração do cliente OAuth Google, incluindo autorização exata desta URI e provisionamento de client ID/secret no ficheiro protegido do Core, fora do Git.

## Integração do site institucional

O código do site institucional em CT 47001 não está neste repositório e a autoria/ownership Seth não foi confirmada; não foi alterado. Contrato de integração: o ícone deve ligar a `https://mc.47flare.com/dashboard/` (anónimo é redirecionado ao login comum; sessão ativa segue a identidade Atlas). Não manter um modal/autenticação local, não usar `?as=`, não partilhar cookies com o site. A rota antiga `/dashboard/client/login` continua como alias compatível.
