# Atlas — release de jornada de clientes

## Identificação

- Registo: 2026-11-10 UTC
- Branch de trabalho: `feature/atlas-core-administration`
- Commit funcional: `b00538331a97d1e45df7a50a98d6b7dd234287bb`
- Commit de validação Linux isolada: `537763b0057937c3df46b543b0da7fea105deb6`
- Commit pai no início da tarefa: `5058765732896029ebd531e264fd8b8ba83dc163`
- Motivo: disponibilizar a jornada mínima de administração e acesso de cliente no Core standalone.

## Release e preservação

- Release candidata instalada: `/opt/47flare-core-standalone/releases/atlas-client-journey-b005383/app`
- Release anterior preservada: `/opt/47flare-core-standalone/releases/atlas-proxy-https-5b7e5ed/app`
- Artefacto: `atlas-client-journey-b005383.tar.gz`, 192572 bytes.
- SHA-256 do artefacto: `99a99abf614fa07bf872e864d27e99a812535e97e2b0b7c96829ff0114c1344e`.
- Código da release, testes sintéticos e manifesto Git preservados; nenhuma identidade de cliente foi criada.
- SQLite operacional e configuração systemd ficaram em armazenamento privado do CT. Não foram copiados para Git.

## Backups privados

- SQLite consistente, feito pela API de backup SQLite enquanto a aplicação estava online: `/opt/47flare-core-standalone/backups/standalone-before-atlas-client-b005383-20261110T1521Z.sqlite3`.
- SHA-256 SQLite: `d3d70d642fd4fb202808d4fb7cb3a5dedf929fdd3c60fff332060bc7db83c4af`.
- Integridade SQLite confirmada: `ok`; modo `0600`.
- Configuração da unidade systemd e drop-ins: `/opt/47flare-core-standalone/backups/standalone-systemd-before-atlas-client-b005383-20261110T1525Z.tar.gz`.
- SHA-256 systemd: `e296dad46baf5fd2a3db6224233431d4f27ecba67c89c1ec53e06c43b8ed80c8`; modo `0600`.
- Estes ficheiros permanecem privados no CT; este manifesto contém apenas caminhos e hashes, sem dados, tokens ou credenciais.

## Atualização aplicada

Foi aplicada a migração aditiva e idempotente `upgrade-client-schema` contra a SQLite existente. A comparação com o backup confirmou integridade, esquema de cliente presente e linhas de autenticação Superadmin inalteradas. Não existiam tokens de ativação nem contas de clientes criadas pela intervenção.

O drop-in `/etc/systemd/system/47flare-core-standalone.service.d/zz-atlas-client-journey.conf` aponta o `WorkingDirectory` para a nova release. O perfil HTTPS do proxy e os restantes drop-ins foram preservados. Caddy, Basic Auth e outros vhosts não foram alterados.

## Funcionalidades

- Ativação com token aleatório de utilização única, prazo e armazenamento apenas do hash; o token bruto é apresentado uma vez ao administrador para entrega privada.
- Password de cliente com armazenamento scrypt e login sujeito ao limitador existente.
- Seleção de conta validada pela associação ativa no backend.
- Sessão de cliente em cookie `Secure`, `HttpOnly` e `SameSite` apropriado ao perfil.
- Grants `servers:view` verificados na operação, incluindo identidade, estado, associação, conta selecionada, capacidade e recurso.
- Revogação de associação/grant aplicada imediatamente aos pedidos seguintes; recursos de outra conta não são revelados.
- Login e autenticação Superadmin existentes preservados.

## Validação

- Testes Linux isolados da jornada: 6 passaram; a base sintética ficou em `/tmp` e não incluiu dados reais.
- Conjunto direcionado local: 45 passaram.
- Suite completa antes dos dois commits finais de CLI/melhoria de teste: 1018 passaram, 17 ignorados. A CLI de migração e o ajuste do diretório temporário foram depois cobertos pelo conjunto direcionado.
- HTTP interno via origem proxy confiável: login Superadmin 200, login cliente 200, ativação 200, rota administrativa sem autenticação 401, rota de recursos sem autenticação redireciona para login, seleção sem autenticação 401.
- Cookie de cliente observado com `Secure` e `HttpOnly`; o valor nunca foi registado.
- Pedido direto por origem não confiável recebeu 403.
- Serviço systemd ativo, listener em `192.168.1.100:18770`, `WorkingDirectory` da release candidata. A resposta HTTP real local foi exercitada.

## Acesso público e condição do Edge

`https://core.47flare.com` continua protegido pela Basic Auth temporária do Caddy. A Basic Auth não foi removida e a configuração do Edge não foi alterada. Por isso, a jornada foi validada pelo endpoint interno autorizado, mas o login de cliente não está ainda acessível publicamente sem a password temporária do Edge.

Antes da remoção no vhost exclusivo `core.47flare.com`, o proprietário deve rodar a password Superadmin temporária exposta, testar as rotas privadas e a recusa administrativa sem autorização. Depois, o responsável do Edge pode remover apenas o bloco Basic Auth desse vhost, validar/recarregar Caddy e verificar o HTTPS público. O Caddy deve continuar a fornecer TLS e reverse proxy. Nenhum outro vhost deve ser afetado.

## Rollback

Para voltar ao código anterior, remover apenas o drop-in `zz-atlas-client-journey.conf`, executar `systemctl daemon-reload` e reiniciar `47flare-core-standalone.service`; a unidade regressa ao `WorkingDirectory` definido pela configuração preservada, atualmente a release `atlas-proxy-https-5b7e5ed`. Confirmar listener e HTTP após o reinício.

A migração é aditiva. Não restaurar a cópia SQLite sobre dados escritos após a atualização sem reconciliar essas escritas. Se for necessária recuperação de dados, preservar primeiro uma nova cópia consistente e avaliar as alterações desde o backup.
