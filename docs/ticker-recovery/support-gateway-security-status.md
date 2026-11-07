# Estado da autenticação e reconciliação

> Registo histórico do Ticker em 26a0865. Descreve o contexto da altura. O estado atual e a ativação do gateway estão fora desta recuperação.

Na inspeção de leitura de 05-11-2026, o ficheiro estático do Stalwart não
apresentou opções explícitas SPF, DKIM, DMARC ou Authentication-Results nas
linhas pesquisadas. Isso não prova que estejam desativados: o servidor usa
armazenamento interno e pode ter configuração adicional. Não foi estabelecido
um contrato de proveniência que distinga um cabeçalho criado pelo servidor de
um cabeçalho introduzido pelo emissor. O gateway, por isso, envia todas as
mensagens para triagem e não usa esses cabeçalhos para conceder acesso.

O Superadmin pode investigar tentativas em `claimed` ou `uncertain` e registar
uma decisão fundamentada para as incertas. `accepted` significa submissão
confirmada, não entrega final. `rejected` exige evidência de falha; `unknown`
preserva o estado incerto. Nenhuma das decisões volta a enviar automaticamente.
Ausência em fila SMTP ou existência de Message-ID isoladamente não prova o
resultado. Uma reserva `claimed` pode estar associada a um worker ativo;
apenas após confirmar que terminou pode ser marcada como incerta pelo processo
administrativo externo existente.

A recolha e o envio permanecem desligados operacionalmente. O transporte IMAPS
atual faz leitura de mensagens não lidas, mas ainda não tem um cursor persistente
de UID/UIDVALIDITY nem paginação que garanta reconciliação completa após grande
volume ou indisponibilidade. Não ativar o worker até resolver e testar esse ponto.
