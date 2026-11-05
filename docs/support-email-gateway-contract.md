# Contrato de integração: Support Email Gateway

Estado: preparação; o processamento de tickets e o envio de email não estão ativados.

## Identidade e serviços

Em 2026-11-05, a API administrativa REST do Stalwart 0.15.5 confirmou o principal
individual `support@47flare.com`, ID 32. Foi criado sem password. A quota e a
utilização não foram devolvidas na projeção usada; não inferir zero ou ilimitado.
Uma credencial dedicada ao gateway ainda não foi criada.

O endpoint administrativo pertence ao backend do Mission Control. O gateway de
email deve usar uma identidade própria e o mínimo de permissões para o trabalho
aprovado; não deve receber nem reutilizar a chave administrativa do BO. O nome
de certificado verificado para o servidor Stalwart é `mx.47flare.com`. Não
desativar verificação TLS.

## Integração a confirmar

- A equipa do gateway deve confirmar protocolo, portas, autenticação, acesso à
  caixa e permissões necessárias antes de implementar a recolha ou envio.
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
