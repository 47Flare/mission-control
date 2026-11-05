# Contrato de integração: Support Email Gateway

Estado: autenticação validada; o processamento de tickets e o envio de email não estão ativados.

## Identidade e serviços

Em 2026-11-05, a API administrativa REST do Stalwart 0.15.5 confirmou o principal
individual `support@47flare.com`, ID 32. Foi configurada uma credencial exclusiva
para esta conta e o servidor confirmou o papel `user` sem papel administrativo.
A quota e a utilização não foram devolvidas pela API administrativa nem pelo
comando IMAP `GETQUOTAROOT`; não inferir zero ou ilimitado.

O endpoint administrativo pertence ao backend do Mission Control. O gateway de
email deve usar uma identidade própria e o mínimo de permissões para o trabalho
aprovado; não deve receber nem reutilizar a chave administrativa do BO. O hostname
é `mx.47flare.com`. Em 2026-11-05, no CT 47000, foram autenticados com verificação
de certificado e hostname IMAPS implícito na porta 993 e SMTP submission TLS
implícito na porta 465. Foram testados tanto a resolução normal do hostname como
o IP privado com SNI. Os testes efetuaram login e logout; não leram nem enviaram
mensagens. Não desativar verificação TLS.

## Obtenção da credencial

No CT 47000, `/etc/47flare-bo/support-gateway.env` pertence a root e tem modo
`0600`; o diretório pertence a root e tem modo `0700`. O ficheiro contém as
variáveis `SUPPORT_MAIL_HOST`, `SUPPORT_MAIL_USERNAME` e `SUPPORT_MAIL_PASSWORD`
esperadas pelo transporte existente. Nunca imprimir ou copiar os valores para
logs, Git, SQLite ou mensagens. O segredo não é a chave administrativa.

Após aprovação específica da configuração operacional, o systemd pode ler este
ficheiro por `EnvironmentFile=/etc/47flare-bo/support-gateway.env` no serviço
do gateway. O systemd lê o ficheiro protegido antes de executar o serviço; o
segredo fica no ambiente do processo e exige proteção do serviço e do host.
Esta instrução não foi instalada e não ativa o transporte. A definição de
`SUPPORT_EMAIL_TRANSPORT=imap_smtp` permanece uma decisão de ativação separada.
O papel `user` é uma identidade dedicada à caixa; as suas permissões efetivas
por protocolo ainda não foram limitadas ou auditadas individualmente.

## Integração a confirmar

- A equipa do gateway deve validar permissões, gestão de segredos e o transporte
  integrado antes de implementar ou ativar recolha ou envio.
- A credencial deve ser disponibilizada por um mecanismo protegido no serviço
  autorizado, fora do código, SQLite, logs e respostas públicas.
- A API administrativa REST 0.15.5 serve para gestão de principals; não é um
  contrato validado para processamento de mensagens ou tickets. O `x:Account/set`
  da documentação atual pertence à gestão mais recente e não deve ser aplicado
  à instalação 0.15.5 sem uma atualização e migração próprias.
- Antes de ativar o gateway, definir a forma de reconhecer mensagens já tratadas,
  evitar criação duplicada de tickets e confirmar a política de acesso ao conteúdo.
  Não enviar mensagens nem ativar processamento automático sem autorização.

O Mailservice desta branch ainda não implementa um endpoint de escrita pronto
para o gateway nem uma interface de rotação de credenciais.
