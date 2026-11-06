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

O código admite tokens até 8192 caracteres. A linha HTTP também inclui método,
caminho, restantes parâmetros e versão do protocolo; por isso, uma linha com
um token de 8192 caracteres é maior do que 8192 bytes. Antes da ativação,
validar os limites efetivos de cada proxy e do servidor de aplicação para
URLs representativos, incluindo o maior token permitido. O valor `MAX_CONTENT_LENGTH`
do Flask limita o corpo, não estabelece o limite da linha de pedido.

O carregador atual da configuração verifica ficheiro regular e permissões sem
acesso a grupo/outros. A propriedade e a ausência de ligações simbólicas do
ficheiro JSON não são verificadas pelo carregador; a preparação operacional deve
proteger também o diretório e controlar propriedade e substituição do ficheiro.
