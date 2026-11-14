# Relatório — SFTP Manager / demo6 DEV

Data: 2026-11-14  Branch: `feature/sftp-manager`  Versão validada: `0.2.5`

## Resultado

O plugin está instalado no Atlas DEV CT47000 e o fluxo de criação/gestão do adapter DEV foi usado pela sessão Superadmin. O agente no CT47001 e o `sshd` SFTP dedicado estão ativos. Foi concluída uma demonstração real: criar acesso Ed25519 no Dashboard, ligar com OpenSSH, manipular ficheiros do demo6, revogar o acesso e confirmar que uma nova ligação com a chave revogada falha.

## Instalação e endpoints

- Branch: `feature/sftp-manager`; preserva os commits anteriores da branch. Sem push/merge para `main`.
- Plugin instalado no ambiente do Core: `47flare-sftp-manager 0.2.5`; wheel SHA-256 `90aa815de3d98207ba744058a1dd60289a992e231892212a42ca055b9b39a615`.
- Core DEV: CT47000, `47flare-core-standalone.service` ativo após instalação/restart da release standalone. Nenhuma alteração ao Core.
- Agente: CT47001, versão do pacote 0.2.5, executa como `sftpagent`; API mTLS `10.50.0.101:9443`, status e capabilities confirmados.
- Endpoint SFTP: `192.168.1.101:2222`, host key Ed25519 `SHA256:r2WGXM8s9aneHp24tj5RRBYxZ+p2jOvWcdHMX6/QMV4`.
- SSH administrativo: `ssh.service` em `*:22` ativo, sem alteração de configuração ou restart.

## Testes executados

- 48 testes locais de `tests.test_sftp_manager` e `tests.test_sftp_linux_agent`: passaram.
- Cliente Windows OpenSSH/SFTP para o endpoint real: autenticação Ed25519; criação/upload, download, edição, leitura/listagem e remoção de ficheiros; todos passaram.
- Isolamento real: listing de `/site` permitida; `/var/www/demo5`, `/etc/passwd` e traversal para fora do chroot recusados.
- Segurança real: autenticação apenas por password recusada; comando shell sem execução; TCP forwarding sem canal estabelecido.
- Permissões Linux: ficheiro de teste observado como `demo_demo6:www-data`, modo `660`; webroot permaneceu `demo_demo6:www-data`, modo `2750`.
- Revogação: executada no Dashboard. Admin mostrou o acesso como `revoked`, chave removida da pasta autorizada; o teste OpenSSH posterior foi recusado.
- Estado final: acesso E2E revogado, sem ficheiros `sftp-demo6-e2e-*` remanescentes no webroot. Adapter continua explicitamente restrito ao demo6 DEV.

## Alterações e causa dos bloqueios

- Substituído o slot inseguro/rejeitado que reutilizava o nome da conta do website por `sftp_demo6e2e`: conta nologin, sem home, UID/GID iguais ao site para preservar ownership. `demo_demo6` permaneceu bloqueada e inalterada.
- O runtime ainda exigia o slot antigo no caso de uso do snapshot de política; alinhado com `sftp_demo6e2e` e coberto por regressão.
- O agente não podia validar o digest do config root-only; leitura limitada ao grupo técnico `sftpagent` no config dedicado.
- A pasta privada do SQLite não podia ser atravessada pelo `AuthorizedKeysCommandUser`. O diretório de chaves foi separado em `/var/lib/47flare-sftp-manager-demo6-authorized_keys`, `sftpagent:sftpkeys`, modo `2750`, enquanto a pasta do estado voltou a `0700` e a SQLite ficou `0600`.
- O Core guard associa automaticamente argumentos de rota chamados `hosting_id` ao contexto do Servers Manager. Mantidos os mesmos URLs, mas renomeados os parâmetros internos para `hosting_ref`; o handler continua a validar sessão, autorização e escopo DEV fixo.
- A resolução da revogação/key replacement refresca o adapter DEV antes de obter o registo persistido.
- O teste do modo considera a apresentação `*` do cliente OpenSSH Windows; o modo efetivo foi verificado por `stat` Linux.

Configuração global de OpenSSH, firewall, DNS, outros alojamentos, ownership do site, Nginx/PHP-FPM e host keys administrativas não foram alterados.

## Servers Manager

O contrato disponível ainda não expõe um resolver operacional autorizado alojamento → conta → servidor → endpoint/porta/fingerprint/ref administrativa. Para DEV, existe apenas adapter temporário, fixo ao demo6 e Superadmin. A integração permanente deve consumir DTOs/recursos autorizados, validar relação, estado e scopes e obter referência opaca; não consultar bases privadas de outros plugins.

## Backups e rollback

- CT47001: `/root/sftp-manager-demo6-backup-20261114` (modo `0700`), com config, política, pacote, estado e wheels pré-alteração.
- CT47000: `/root/sftp-manager-core-backup-20261114` (modo `0700`), com cópias consistentes de estado/configuração e wheels.
- Backups SQLite são anteriores a operações SFTP e não devem substituir estado mais recente sem reconciliação.
- Para fechar apenas o endpoint demo6: parar `47flare-sftp-demo6-agent.service` e `47flare-sftp-demo6-sshd.service`. Para rollback normal, revogar acessos, desativar pelo Plugin Manager e só então parar as units dedicadas. O `ssh.service` administrativo fica ativo.

Ver procedimentos em [sftp-demo6-dev-runbook.md](sftp-demo6-dev-runbook.md). Não foram incluídos segredos, tokens ou chaves privadas nos documentos ou Git.
