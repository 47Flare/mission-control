# SFTP Manager

Plugin Atlas para administrar acessos SFTP autenticados exclusivamente por chaves Ed25519. O Dashboard recebe apenas a chave pública; a chave privada permanece no dispositivo do utilizador. Para criar um par local: `ssh-keygen -t ed25519 -a 64 -f 47flare-sftp`; importar apenas o ficheiro `.pub`.

## Estado no DEV — 2026-11-14

`47flare-sftp-manager 0.2.5` está instalado no Core DEV CT47000 e o fluxo do Dashboard está operacional para o adapter DEV, explicitamente limitado ao alojamento demo6 e a Superadmin. O Plugin Manager mantém o estado ativo; não houve alterações ao Core. O adapter não concede acessos a clientes e não consulta bases privadas de outros plugins.

O agente Linux 0.2.5 e o `sshd` dedicado estão ativos no CT47001. SFTP: `192.168.1.101:2222`, host key Ed25519 `SHA256:r2WGXM8s9aneHp24tj5RRBYxZ+p2jOvWcdHMX6/QMV4`. API mTLS de gestão: `10.50.0.101:9443`. Acesso administrativo continua no `ssh.service` em `*:22`, sem alteração.

O acesso E2E foi criado no Dashboard, autenticado por OpenSSH, usado para operações reais no demo6 e revogado. A ligação seguinte com a chave revogada foi recusada. Upload, download, edição, eliminação, isolamento do chroot, bloqueio de password/shell/forwarding e revogação foram validados. O ficheiro criado durante o ensaio foi removido; a propriedade e permissões originais do webroot permaneceram intactas. Ver o [runbook de validação DEV](sftp-demo6-dev-runbook.md) e o [relatório](sftp-agent-linux-report.md).

O agente foi corrigido para usar um utilizador técnico SFTP dedicado `sftp_demo6e2e` (`nologin`, sem home utilizável), que partilha UID/GID do website para manter a propriedade dos ficheiros compatível com PHP-FPM/Nginx. A conta original `demo_demo6` permaneceu bloqueada. O helper de chaves tem diretório próprio, fora da pasta privada do SQLite.

## Contratos e limites

A implementação usa o contrato SDK/Core oficial, permissões verificadas nos handlers, persistência SQLite própria e referências `sftp_access` através de `context.resources`. O Core valida sessão, autorização e CSRF; o adapter DEV só aceita o escopo fixo demo6. URLs continuam estáveis; nomes internos dos parâmetros de rota evitam o guard host-context do Core quando o contexto é fornecido pelo adapter autorizado.

O Servers Manager ainda não fornece um resolver operacional autorizado para associação alojamento → servidor → endpoint/porta/host key/referência administrativa. O adapter temporário cobre exclusivamente demo6. A integração permanente depende de um DTO/resolver host-owned com relações, estado, scopes, endpoint, fingerprint e referência opaca validados. Não consultar bases privadas de outros plugins.

## Validação

- Testes locais de plugin e agente: 48 passaram.
- OpenSSH real, chave ativa: password/shell/forwarding bloqueados; upload/download/edição/eliminações e tentativas de fuga do chroot aprovadas.
- Atributos reais em Linux: ficheiro de teste `demo_demo6:www-data`, modo `660`; webroot continua `demo_demo6:www-data`, modo `2750`.
- Após revogar no Dashboard, OpenSSH recusou a chave Ed25519. O registo no Dashboard ficou `revoked` e o ficheiro autorizado desapareceu do agente.

Wheel DEV `0.2.5`, SHA-256 `90aa815de3d98207ba744058a1dd60289a992e231892212a42ca055b9b39a615`. Sem push ou merge.
