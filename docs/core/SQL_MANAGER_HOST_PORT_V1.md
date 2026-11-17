# SQL Manager host port v1

## Estado

Este contrato implementa a capability host-owned `sql-manager.sql` para o
plugin `sql-manager` 0.6.0. Usa Plugin Contract v1.0, Core API 1.1.0,
Resource Registry v1 e Service Entitlements. A wheel não cria a capability,
aprovação de distribuição, associação de serviço, pacote nem grants.

## Aprovação da distribuição

O catálogo privado do host deve incluir uma única entrada:

```json
{
  "name": "sql-manager",
  "distribution_name": "47flare-sql-manager-plugin",
  "entry_point_name": "sql-manager",
  "entry_point_value": "flare_sql_manager:create_plugin",
  "module_name": "flare_sql_manager",
  "manifest_path": "flare_sql_manager/manifest.json",
  "port_keys": ["sql-manager.sql", "core.service_entitlements"],
  "initialize_on_startup": true,
  "resource_read_types": ["database"],
  "resource_read_relations": []
}
```

O Core entrega `sql-manager.sql` apenas à distribuição aprovada, depois de
verificar o manifesto e os ficheiros da wheel. A porta recusa outro plugin e
exige as permissões e o serviço declarados no manifesto. O host não descobre
arbitrariamente entry points e a instalação não ativa o plugin.

## Resolução e revalidação

Em cada enumeração ou obtenção de adapter, o host:

1. Revalida a sessão autenticada e o contexto da conta atual. Um cliente só
   pode resolver a sua conta ativa; o Superadmin utiliza o resolver delegado
   de contexto e continua sujeito à autorização Core.
2. Revalida `sql-manager:view` na associação de serviço ativa
   `sql-manager.sql`, pertencente ao plugin. Uma associação suspensa, conta
   inativa, grant revogado, serviço inativo ou falha de resolver recusa o
   pedido seguinte.
3. Consulta `core.service_entitlements`. As quotas de `databases` e
   `sql_users`, unidade `count`, são verificadas pelo plugin em cada criação;
   a ausência da quota relevante bloqueia a escrita.
4. Lê a configuração host-owned, filtra os `server_id` atribuídos à conta e
   volta a resolver o servidor escolhido imediatamente antes de devolver o
   adapter. O ID de servidor é opaco; endpoints e identificadores SQL nunca
   vêm do browser.
5. Emite auditoria sem host, username, password, chave, CA, SQL ou mensagem do
   driver. A falha da auditoria bloqueia a resolução.

O Plugin Manager continua a aplicar a permissão específica da rota
(`view`, `manage`, `delete` ou `admin`) e CSRF antes de executar o código do
plugin. O Resource Registry valida a conta, associação, ownership e estado do
recurso durante leitura, publicação e revogação. A porta SQL não substitui
essas decisões.

## Configuração privada do host

O composition root lê `/opt/47flare-core-standalone/instance/sql-manager-servers.json`.
O ficheiro é privado, propriedade do utilizador do serviço, não versionado e
sem credenciais em claro. Tem `format: 1`, `servers` e `accounts`. Exemplo
sintético (os caminhos e valores reais pertencem ao armazenamento privado):

```json
{
  "format": 1,
  "servers": {
    "lab-mariadb": {
      "host": "10.50.0.103",
      "port": 3306,
      "username": "sqlm_lab_admin",
      "password_file": "/opt/47flare-core-standalone/instance/sql-manager/secrets/lab.password",
      "ca_file": "/opt/47flare-core-standalone/instance/sql-manager/ca/lab-ca.pem"
    }
  },
  "accounts": {
    "synthetic-account-a": {
      "server_ids": ["lab-mariadb"],
      "database_prefix": "atlas_a_",
      "sql_user_prefix": "atlas_user_a_",
      "sql_user_host": "10.50.0.100",
      "max_databases": 3,
      "max_sql_users": 3,
      "protected_databases": []
    }
  }
}
```

O segredo de password é um ficheiro separado com modo `0600`; a CA fica dentro
da instância, sem permissões de escrita para grupo/outros. O resolver rejeita
symlinks, caminhos fora da instância, donos/modos inseguros, endpoint não
privado, identidade `root`, ausência de TLS/CA, configuração inválida e
prefixes sobrepostos. O endpoint SQL é um IP privado autorizado pelo host;
TLS verifica certificado e identidade. A configuração SSH opcional exige
fingerprint SHA-256 fixada, chave privada protegida e apenas forwarding
TCP para o MariaDB fixo. Sem perfil SSH confiável, o provider usa TCP privado
com TLS validado. Falhas são convertidas em códigos sanitizados.

Os prefixes de base de dados e de utilizador são independentes por servidor e
conta; prefixes iguais ou prefixos contidos uns nos outros são rejeitados. O
host deve atribuir um principal MariaDB de gestão dedicado, nunca `root`, e
conceder apenas as operações administrativas necessárias ao plugin. As
credenciais não são entregues ao browser, ao Resource Registry, a logs nem a
auditoria. A conta administrativa é um segredo do host; sessões de cliente
utilizam apenas os utilizadores SQL individuais criados no namespace da sua
conta.

## Provisionamento operacional

1. Criar o serviço de catálogo `sql-manager.sql`, o estado da associação na
   conta sintética e um pacote com limites `databases`/`sql_users` em `count`.
2. Conceder `sql-manager:view` e apenas os grants de escrita adequados aos
   utilizadores sintéticos. `deny` prevalece; ativar o plugin não concede
   grants.
3. Configurar uma ligação privada e a CA no armazenamento privado do host.
4. Ativar através do Plugin Manager e verificar `Desired=Applied=Active`, a
   rota, navegação, CSRF, health e isolamento antes de qualquer cliente real.
5. Para desativar, usar o Plugin Manager e recompor o Core. Isso remove rotas e
   menu; não apaga bases, utilizadores ou histórico do Resource Registry.

O teste de laboratório pode criar/eliminar somente bases e utilizadores
sintéticos identificados por prefixes dedicados. Não aponta ao CT 247. O
contrato não implementa phpMyAdmin nem credenciais partilhadas de cliente.

## Testes de conformidade

- conta/servidor ativos e resolução repetida por pedido;
- conta diferente, membership ausente, serviço suspenso e grant revogado;
- quotas ausentes, unidades inválidas e limites do package;
- configuração ausente/inválida, endpoint público, secret com permissões
  abertas, CA/TLS inválidos e fingerprint SSH alterada;
- namespaces sobrepostos, utilizadores/recursos fora do prefixo;
- auditoria sanitizada e fail-closed;
- CSRF, login, autorização, Resource Registry e desativação sem regressão do
  Core.

O contrato não fornece CRUD genérico para configurar segredos por browser. A
configuração de endpoints, CA, SSH e principals de gestão continua controlada
por operador no armazenamento privado host-owned.
