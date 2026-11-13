# Configuração declarativa de plugins — Core API 1.1

## Estado

O Core valida `configuration_schema` no manifesto e fornece uma página genérica em `/dashboard/admin/plugins/<plugin_id>/settings`. Só o Superadmin com autorização Core positiva `admin:plugins` pode abrir ou alterar a página, e apenas enquanto o plugin estiver ativo. O Core é responsável pelo formulário, CSRF, persistência, proteção de segredos e auditoria; o plugin não cria páginas ou tabelas administrativas no Core.

`configuration` continua a ser uma lista de chaves para compatibilidade. Cada campo em `configuration_schema` deve estar nessa lista e começar por `<plugin_id>.`. Manifestos v1 sem schema continuam válidos, mas não geram formulário.

## Schema

Cada campo declara `key`, `type`, labels `pt`/`en` e `required`. Tipos suportados: `string`, `integer`, `number`, `boolean` e `choice`. Opcionalmente pode declarar `description`, limites de comprimento ou valor, `choices` e `default`. Apenas strings podem ser secretas; um segredo não pode ter valor por omissão no manifesto. O Core limita a dimensão do schema, número de campos e tamanhos dos valores.

Exemplo sintético inspirado numa configuração de email do Ticker; não contém credenciais reais:

```json
{
  "name": "ticker",
  "configuration": [
    "ticker.imap_host", "ticker.imap_port", "ticker.imap_tls",
    "ticker.imap_user", "ticker.imap_password", "ticker.smtp_host",
    "ticker.smtp_port", "ticker.smtp_tls", "ticker.from_address",
    "ticker.auto_process"
  ],
  "configuration_schema": [
    {"key":"ticker.imap_host","type":"string","label":{"pt":"Host IMAP","en":"IMAP host"},"required":true,"max_length":255},
    {"key":"ticker.imap_port","type":"integer","label":{"pt":"Porta IMAP","en":"IMAP port"},"required":true,"minimum":1,"maximum":65535},
    {"key":"ticker.imap_tls","type":"boolean","label":{"pt":"TLS IMAP","en":"IMAP TLS"},"required":true},
    {"key":"ticker.imap_user","type":"string","label":{"pt":"Utilizador IMAP","en":"IMAP user"},"required":true,"max_length":255},
    {"key":"ticker.imap_password","type":"string","label":{"pt":"Password IMAP","en":"IMAP password"},"required":true,"secret":true,"max_length":512},
    {"key":"ticker.smtp_host","type":"string","label":{"pt":"Host SMTP","en":"SMTP host"},"required":true,"max_length":255},
    {"key":"ticker.smtp_port","type":"integer","label":{"pt":"Porta SMTP","en":"SMTP port"},"required":true,"minimum":1,"maximum":65535},
    {"key":"ticker.smtp_tls","type":"boolean","label":{"pt":"TLS SMTP","en":"SMTP TLS"},"required":true},
    {"key":"ticker.from_address","type":"string","label":{"pt":"Remetente","en":"Sender"},"required":true,"max_length":255},
    {"key":"ticker.auto_process","type":"boolean","label":{"pt":"Processamento automático","en":"Automatic processing"},"required":true}
  ]
}
```

O Core rejeita campos desconhecidos e valores com tipos ou limites inválidos. Regras específicas como hostname válido, domínio permitido ou comportamento da ligação pertencem ao plugin. O formulário partilhado nunca tenta ligar-se a IMAP ou SMTP. O plugin pode oferecer uma operação própria para testar a ligação, protegida pela política de autorização e CSRF do Core.

## Leitura pelo plugin

O composition root confiável injeta um `PluginConfigurationProvider` em `CoreServices`. O `PluginManager` entrega ao plugin ativo uma vista de leitura limitada ao respetivo ID e às chaves do schema ativo:

```python
host = context.settings.get("ticker.imap_host")
port = context.settings.get("ticker.imap_port")
password = context.settings.get_secret("ticker.imap_password")
```

`get()` nunca devolve valores secretos; `get_secret()` só devolve campos declarados `secret: true`. A vista não tem método de escrita e não permite consultar outro namespace. As alterações ficam visíveis sem reiniciar o Core.

## Persistência, segredo e auditoria

- A instância standalone guarda valores em `plugin-config.sqlite3` e a chave de cifra em `plugin-config.key`, ambos na raiz privada da instância. Em POSIX, diretório `0700` e ficheiros `0600` pertencentes ao utilizador do serviço.
- AES-GCM cifra os valores secretos. Um segredo é apenas de escrita no formulário: campo vazio mantém o valor, e um campo opcional pode ser removido explicitamente. Segredos nunca são devolvidos ao HTML nem ao log geral.
- Guardar exige Superadmin, autorização `admin:plugins` e o token CSRF partilhado. O histórico privado regista pseudónimo do ator e nomes das chaves alteradas, nunca valores. O evento é gravado na mesma transação SQLite que as configurações.
- A desativação ou remoção torna a página e a vista de runtime indisponíveis, mas conserva configurações e histórico. Reinstalar não restaura permissões revogadas. Uma ativação futura intencional pode reutilizar a configuração histórica.
- Se a base de configurações existir sem a chave, ou a chave tiver permissões inseguras, a aplicação falha fechada. O Core não cria outra chave que tornaria os valores cifrados ilegíveis.

Esta base é separada da SQLite de clientes e do `plugin-state.sqlite`. Um backup tem de incluir a base e a respetiva chave, de forma privada e consistente. Nunca adicionar esses ficheiros ao Git.

## Outras declarações do manifesto

`features`, `permissions`, `services`, `navigation` e ações aprovadas de assistente são reconhecidos nos contratos e lifecycle existentes. `email_integrations`, `email_templates` e `events` são validados e apresentados no Plugin Manager como declarações; ainda não existe renderer/sender comum de email nem event bus genérico. Uma declaração desses tipos não envia email, não despacha eventos nem provisiona serviços.

## Testes e diagnóstico

`tests/test_plugin_configuration.py` usa um plugin fictício com configurações IMAP/SMTP e permissões sintéticas. Confirma formulário Core, CSRF, autorização, gravação cifrada, leitura isolada do plugin, rejeição de valores inválidos e indisponibilidade após desativação. Não estabelece ligação a servidores nem usa credenciais reais.

Se a ligação de configuração não aparecer, confirmar que o source aprovado declara um `configuration_schema` válido, que todas as chaves estão também em `configuration`, que começam pelo ID do plugin e que o estado atual/aplicado é ativo. Uma fonte ausente, desativada, incompatível ou falhada não recebe formulário nem vista de configuração.
