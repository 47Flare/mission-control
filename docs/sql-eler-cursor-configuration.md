# Configuração dos cursores SQL

O fornecedor de leitura é ativado explicitamente no backend através de
`SQL_READ_PROVIDER` e `SQL_READ_CONFIG_FILE`. O ficheiro JSON de configuração
contém, em `servers[server_id].cursor_hmac_key`, uma chave hexadecimal com
pelo menos 32 bytes de material criptográfico. O nome do campo é histórico:
o adaptador deriva dessa chave uma chave AES-GCM para cifrar e autenticar os
cursores. A chave e as referências de credenciais são apenas do backend.

Todos os workers devem ler a mesma chave de um ficheiro protegido e persistente
entre reinícios. Alterar ou perder a chave invalida os cursores ainda ativos;
esses cursores expiram após cinco minutos. Não gerar uma chave por pedido ou
worker, nem guardá-la no repositório ou em respostas HTTP.

O código admite tokens até 8192 caracteres. A primeira página usa GET; GET com
cursor pequeno continua disponível para compatibilidade. A interface envia as
continuações por POST JSON à mesma rota, com `columns`, `page_size` e `cursor`;
o token CSRF da sessão segue no cabeçalho `X-CSRF-Token`. O cursor não é colocado
no URL. O corpo dessa rota POST está limitado a 12 KiB; as restantes rotas
mantêm o limite global Flask de 8192 bytes. A exceção aplica-se apenas ao
endpoint `databases.read_rows` com método POST.

Antes da ativação, validar o encaminhamento do POST através da cadeia de proxy
real. A prova incluída usa Gunicorn e um proxy Python temporário em loopback;
não substitui uma validação do nginx publicado. O valor `MAX_CONTENT_LENGTH`
limita o corpo e não estabelece o limite da linha de pedido.

O carregador atual da configuração verifica ficheiro regular e permissões sem
acesso a grupo/outros. A propriedade e a ausência de ligações simbólicas do
ficheiro JSON não são verificadas pelo carregador; a preparação operacional deve
proteger também o diretório e controlar propriedade e substituição do ficheiro.
