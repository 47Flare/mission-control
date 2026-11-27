# Consultar o ID Registry do servidor de um alojamento

Desde Servers Manager 1.5.7, o Superadmin pode consultar o identificador Registry do servidor-pai de um alojamento através da rota administrativa:

```http
GET /servers-manager/hostings/{hosting_id_local}/registry-server-id?account_id={account_id}
```

Exemplo sintético:

```http
GET /servers-manager/hostings/0123456789abcdef0123456789abcdef/registry-server-id?account_id=acct_a
```

Resposta de sucesso:

```json
{
  "account_id": "acct_a",
  "hosting_registry_id": "<ID Registry do alojamento>",
  "server_registry_id": "<ID Registry do servidor-pai>",
  "relation_type": "servers-manager.server.hosts_hosting"
}
```

O ID do caminho é o identificador local do alojamento; `server_registry_id` é o identificador opaco devolvido pelo Resource Registry, não o ID local do servidor. O valor só é devolvido quando alojamento e servidor estão ativos, ambos associados explicitamente à conta, sem publicação pendente, e a relação persistida corresponde aos IDs Registry atuais. `404` oculta alojamentos/contas não associados; `409` indica que a relação não está num estado confirmado; `403` nega utilizadores sem privilégios Superadmin. A rota não lê a base de dados do Core nem permite escolher IDs de Registry.

Esta leitura fornece a identidade necessária para o binding administrativo do SFTP Manager, mas não cria nem confirma o binding operacional SFTP.
