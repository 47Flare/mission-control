# SQL Manager — Missão 7: SSH e seleção multisservidor

## Resultado

A distribuição `47flare-sql-manager-plugin` passou para **0.5.0**. Mantém Plugin Contract v1.0, Core API 1.1.0, configuração v1 e Resource Registry v1. Não houve alterações ao Core nem ao Servers Manager. A integração phpMyAdmin continua fora do âmbito.

O adaptador agora oferece TCP/TLS direto e SSH local forwarding como transportes selecionáveis por configuração confiável. O SSH é opcional; sem `ssh` na configuração, o transporte TCP anterior continua a funcionar.

Para a especificação implementável da porta host-owned, configuração Atlas e passos de catálogo DEV, ver [SQL_MANAGER_ATLAS_PORT_V1.md](SQL_MANAGER_ATLAS_PORT_V1.md).

## Segurança do transporte

- `SSHForwardConfig` exige host, porta, utilizador e fingerprint SHA-256 OpenSSH explicitamente confiados. A fingerprint é comparada antes de autenticar; uma chave desconhecida ou alterada falha fechada.
- Só são carregadas chaves privadas Ed25519 ou RSA fornecidas pelo host. A chave e a passphrase são campos secretos (`repr=False`) e não são persistidas pelo adaptador, mostradas ao browser, registadas ou enviadas ao Registry. Não se tenta agente SSH nem ficheiros de chaves por caminho implícito.
- O cliente abre um listener TCP efémero apenas em `127.0.0.1`. O canal `direct-tcpip` só aponta ao host/porta SQL da configuração confiável. O transporte não executa comandos remotos. Timeouts de ligação/canal, limite de canais, timeout SQL, fecho e interrupções são tratados.
- O PyMySQL usa o socket local do túnel, mantendo como `server_hostname` o hostname SQL configurado. A CA, certificado e identidade MariaDB continuam obrigatoriamente verificados dentro do SSH; a cifragem SSH não desativa TLS SQL.
- Credenciais SSH e credenciais de gestão MariaDB são independentes. O `MariaDBConfig` continua a rejeitar o utilizador SQL `root`. Erros SSH/SQL são reduzidos a códigos estáveis.

O transporte usa Paramiko **5.1.0**, instalado apenas pelo extra opcional `ssh`; a wheel do plugin não inclui nem instala phpMyAdmin. A implementação usa [`Transport`](https://docs.paramiko.org/en/stable/api/transport.html) e canais `direct-tcpip`; a política explícita de fingerprint substitui aceitação automática de host key. A versão 5.1.0 está publicada no [PyPI](https://pypi.org/project/paramiko/).

## Seleção de servidor e autorização

O plugin mantém compatibilidade com um resolver antigo `for_account(account_id)`. Para várias ligações, o port host-owned `sql-manager.sql` pode expor `server_ids_for_account(account_id)` e `for_server(account_id, server_id)`. O primeiro recebe a conta do `ClientContext`; o segundo tem de devolver configuração apenas quando essa conta está autorizada ao servidor. O plugin valida que o `server_id` devolvido coincide com o selecionado. IDs enviados pelo browser nunca são endpoints nem credenciais e não são aceites fora da lista resolvida para a conta atual.

Os ecrãs de cliente e administração selecionam um `server_id` autorizado. Cada rota resolve novamente o port no backend. Eliminações obtêm o servidor da configuração confiável e comparam-no com o `server_id` do recurso `database` revalidado via `context.resources`; ações sobre privilégios também revalidam que a base pertence ao servidor selecionado. A reconciliação do Registry é limitada ao servidor atual, para que uma listagem num servidor não marque recursos de outros como inativos. O manifesto mantém só o tipo `database` e nenhuma relação nova.

## Servers Manager e configuração Atlas

Foi revista a implementação de referência local `worktrees/atlas-servers-manager` (manifesto 1.0.0 e `servers_manager/README.md`). O Servers Manager publica `server` com metadados `name`, `server_type` e `environment`; endpoints, fingerprints e referências de credenciais não são metadados Registry. O inventário detalhado e as associações permanecem na SQLite privada desse plugin, sem API de leitura disponível ao SQL Manager. Não li essa SQLite, não acrescentei scope `server` nem inventei uma relação.

Assim, o SQL Manager continua independente: o host pode fornecer ligações diretamente no port confiável `sql-manager.sql`. Para seleção automática futura a partir do Servers Manager, o host precisa aprovar `resource_read_types` incluindo `server` no source SQL Manager e fornecer uma associação confiável `server_id` → ID opaco do recurso `server`; o plugin poderá então chamar `context.resources.get` e validar conta/estado. O Registry não fornecerá o endpoint SSH/TLS; ele permanece na configuração privada do host.

O Core Configuration v1 só fornece campos primitivos e segredos de escrita/ leitura; não tem coleção dinâmica de servidores nem método de escrita para o plugin. A página admin atual lista os servidores que o host já disponibilizou e executa diagnóstico TLS/SQL, mas **não cria nem edita ligações**. Esta parte requer um formulário/port de gestão host-owned aprovado ou uma extensão versionada de configuração; não a contornei com armazenamento próprio de credenciais sem proteção aprovada. Os segredos têm de vir de `context.settings.get_secret()` ou `context.secrets.get_secret()` no resolver host-owned.

## Validação executada

- **36 testes locais** passaram: adapter, políticas, HTTP/Core, CSRF, lifecycle, Registry, isolamento por conta, escolha multisservidor e recurso associado a outro servidor.
- **3 testes reais** passaram na CT 47003 com a wheel 0.5.0, Paramiko 5.1.0 e PyMySQL 1.2.3. O harness `tests/sql_manager_ssh_lab.py` verificou: autenticação por chave, host key desconhecida/alterada, passphrase incorreta, chave SSH incorreta, SSH indisponível, password SQL incorreta, destino recusado por `PermitOpen`, ligação TLS real e identidade do servidor, criação/listagem de duas bases account-prefixed, utilizador e grant limitados, recusa de acesso cruzado, quota concorrente, interrupção do túnel e recuperação numa ligação nova.
- O teste foi executado apenas na CT 47003. Antes da execução foi confirmado `mariadbd` PID 255 já ativo em loopback. O harness não inicia nem reinicia MariaDB: cria somente bases/utilizadores `codex_lab_m7*` temporários, instala um sshd separado de laboratório em loopback com conta temporária sem canais de sessão e `PermitOpen localhost:3306`, e limpa os objetos depois. Verificação posterior confirmou zero schemas/utilizadores SQL `codex_lab_m7*`, zero utilizadores SSH temporários, zero sshd de teste e o mesmo executável MariaDB ativo. Não houve escrita no CT 247.
- Não foi testada uma segunda máquina SQL real: a CT de laboratório só tem uma instância MariaDB. A seleção multi-servidor e isolamento do servidor no HTTP foram verificados com provider sintético; a matriz contra servidores físicos adicionais aguarda um segundo alvo descartável.
- O `crypt` module do sistema foi evitado no harness; a password aleatória da conta SSH temporária é enviada por stdin a `openssl passwd` e a autenticação SSH por password permanece desligada.

## Limitações restantes

1. O Atlas DEV precisa aprovar/fornecer `plugin_ports["sql-manager.sql"]` com resolução `server_ids_for_account`/`for_server`, configurações/segredos por servidor e a associação serviço-conta. Esta worktree não alterou o catálogo privado do host nem instalou o plugin no CT 47000.
2. A configuração dinâmica de conexões não cabe no schema atual de Plugin Configuration v1; a página do plugin só escolhe e testa ligações já fornecidas pelo host. O formulário de criar/editar conexões continua pendente de uma capacidade host-owned aprovada.
3. A descoberta automática via Servers Manager não está ativa. Requer aprovação do scope de leitura `server` no catálogo privado e um mapeamento server-resource ID → `server_id`; não requer ler a base privada nem uma relação Registry nova.
4. Não foi validado um segundo servidor físico; não declarar multisservidor de ponta a ponta concluído fora dos providers sintéticos.
5. O acesso real foi só ao MariaDB descartável da CT 47003. CT 247, phpMyAdmin, SSH para servidores externos/partilhados e credenciais de clientes não foram usados.

## Build

Wheel: `devdata/wheel-m7/47flare_sql_manager_plugin-0.5.0-py3-none-any.whl`  
SHA-256: `067a1885416b435ea760db719eb0941b1a8978b68e3a52ec7a33907b4b838c7c`  
Extra opcional: `pip install 47flare-sql-manager-plugin[ssh]` instala Paramiko 5.1.0 e PyMySQL 1.2.3.
