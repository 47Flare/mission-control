# Core standalone — perfil HTTPS atrás de proxy

## Estado da preparação

- Branch: `feature/atlas-core-administration`.
- Commit do código: `5b7e5ed3ad0411a1f48f6a175dc0b42ddbf3949f`.
- Artefacto: `C:\Users\Montas\Documents\47flare\release-lab\atlas-proxy-https-5b7e5ed\atlas-proxy-https-5b7e5ed.tar.gz`.
- SHA-256 do artefacto: `5f98dab75f0fafeec8bb871e860083a8c342703ae111571e8b09a9021efb726f`.
- Cópia staged no CT 47000: `/opt/47flare-core-standalone/releases/atlas-proxy-https-5b7e5ed/`.
- Estado active: continua em `/opt/47flare-core-standalone/releases/atlas-1def33d/app`, perfil `lan-http`.
- Perfil ativo antes desta candidata: `lan-http`.
- Esta alteração prepara um segundo perfil WSGI; não muda o serviço ativo, o Caddy, DNS, firewall, SQLite ou credenciais.
- Caddy Basic Auth adicional foi escolhido pelo proprietário para o vhost inicial; o segredo dessa camada deve ser provisionado no Caddy por mecanismo privado e nunca incluído no repositório ou artefacto.
- Validação Linux da candidata: 9 testes WSGI passaram; `compileall` passou; pacote não contém bytecode. Revalidação de preservação: unidade ativa e login LAN responderam `active`/`200` após o staging.

## Perfis

- `lan-http`: preserva a configuração atual, com cookies Secure desligados para a avaliação LAN HTTP.
- `proxy-https`: requer `FLAREBO_STANDALONE_TRUSTED_PROXY` (IP ou hostname interno resolvível) e `FLAREBO_STANDALONE_PUBLIC_HOST=core.47flare.com`. O WSGI só aceita o peer de proxy resolvido no arranque, exige `X-Forwarded-Proto: https`, valida Host e, se presente, `X-Forwarded-Host`, ignora forwarded metadata não usada e configura `SESSION_COOKIE_SECURE=True`.
- Host e proxy são configuração de ambiente; nenhum IP foi codificado na aplicação. Para a Edge atual, usar o hostname interno `edge.int.47flare.com` quando a resolução DNS estiver disponível.

## Ativação posterior pelo operador do Edge

1. Confirmar que a barreira Basic Auth está ativa no vhost isolado antes de encaminhar tráfego.
2. Apontar o serviço standalone ao diretório da nova release e definir o perfil `proxy-https`, hostname público e hostname interno do proxy acima.
3. Reiniciar apenas `47flare-core-standalone.service`; testar `https://core.47flare.com/dashboard/login`, sessão Secure, login/logout e rejeição de chamadas diretas ao backend (403) ou HTTP via proxy (400).
4. Preservar o perfil anterior para rollback. Para reverter, repor o release anterior e `FLAREBO_STANDALONE_PROFILE=lan-http`, depois reiniciar apenas a unidade standalone.

## Limites

O perfil não altera o Caddy e não constitui prova de certificado ou endpoint HTTPS ativo. A barreira Caddy Basic Auth e a validação TLS permanecem por confirmar pelo operador que aplicará o vhost. Não inserir no manifesto passwords, hashes Basic Auth, cookies, tokens ou dados da SQLite operacional.
