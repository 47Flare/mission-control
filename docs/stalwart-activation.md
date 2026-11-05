# Preparação da configuração Stalwart no BO

Este ficheiro descreve uma proposta para revisão. Não instala configuração,
não altera o serviço e não autoriza ativação nem reinício.

## Credencial

Usar uma credencial de serviço própria, com permissões verificadas e limitadas às
operações aprovadas. O ficheiro `/etc/47flare-bo/stalwart.env` deve ser criado por
um administrador no CT 47000, num diretório privado pertencente a root; o ficheiro
deve pertencer a root e ter permissões 0600. Não incluir credenciais no repositório,
na linha de comandos, em relatórios ou em logs. O ficheiro de ambiente contém as
variáveis `STALWART_API_URL`, `STALWART_API_KEY` e `STALWART_API_KEY_ID`, em formato
aceite por `EnvironmentFile=`. O ID não é atualmente usado para autenticação pelo
adaptador; a credencial Bearer é transmitida apenas pelo backend.

O exemplo de drop-in em `deploy/systemd/47flare-bo.service.d/stalwart.conf.example`
indica o ficheiro a carregar. O systemd lê o ficheiro e fornece as variáveis ao
processo; valores no ambiente podem ser acessíveis a processos ou administradores
com privilégios suficientes. Restringir o acesso ao serviço e ao host, proteger
backups e não imprimir o ambiente do processo. Validar os nomes presentes, sem
imprimir valores, e testar o certificado com o nome `mx.47flare.com`.

## Plano de instalação e reversão

1. Confirmar a versão instalada, permissões efetivas da credencial, backup e
   configuração atual do serviço. Rever o ficheiro de ambiente e o drop-in isolados.
2. Pedir aprovação específica para alterar o serviço operacional e reiniciá-lo;
   instalar então o drop-in e o ficheiro protegido, validar a configuração systemd
   e aplicar o plano de manutenção aprovado.
3. Verificar saúde do BO, identidade do processo, presença das variáveis sem
   imprimir valores e leitura administrativa com TLS validado. Não executar
   escritas sem recursos artificiais e plano expressamente aprovados.
4. Em caso de falha, restaurar o drop-in anterior e a versão anterior da aplicação
   conforme o plano aprovado; manter bases e caixas existentes, verificar o serviço
   e revogar a credencial se houver suspeita de exposição.

O motor de escrita, os limites comerciais, a reconciliação de alterações e os
testes de ponta a ponta ainda precisam de implementação e validação antes da
ativação. O adaptador atual continua exclusivamente de leitura.
