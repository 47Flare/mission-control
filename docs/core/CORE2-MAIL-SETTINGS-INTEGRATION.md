# Core 2.0 — configuração do mailer transacional

## Estado

O mailer standalone pode consumir o schema `core_mail_settings_schema()` em
`core/mail_settings.py`. A integração é opt-in: o host inclui esse schema no
`settings_schemas` passado a `initialize_standalone_settings()` e a
`create_standalone_app()`, usando o mesmo schema registado na SQLite e a chave
externa já provisionada. O arranque não inicializa nem migra os stores.

O schema contém host, porta, modo TLS (`ssl` ou `starttls`), utilizador,
remetente, nome de remetente, URL pública e referência do segredo SMTP. Os
defaults reproduzem os valores legados; ativar Core Settings sem valores
explícitos não altera por si só o transporte atual.

O campo `mail.sender_email` não constitui autorização para usar esse endereço.
O mailer aplica uma allowlist de identidades injetada pelo host; por omissão,
só `support@47flare.com` é aceite. Um host que aprove identidades adicionais
tem de fornecer explicitamente `SMTPSenderPolicy` durante a composição. Um
remetente fora da política deixa o mailer indisponível antes da ligação SMTP.

## Segredo

`mail.smtp_password` é uma referência Secret Store em scope global Core. Um
Superadmin pode defini-la, rodá-la ou revogá-la na página Core Settings, numa
operação POST com CSRF e autorização revalidada dentro da transação. O valor
vai diretamente para o Secret Store; a configuração comum mantém só a
referência opaca e a página apresenta apenas se está configurado.
`CoreSettingsStore.resolve_secret_for_host()` só deve ser chamado por serviços
confiáveis do host e nunca pelo plugin ou por uma rota HTTP. O mailer resolve
o valor em memória imediatamente antes de autenticar, não o conserva no objeto
e não o escreve em logs, configuração comum ou respostas HTTP.

O convite de ativação usa agora `core.mail_templates`. O registry em memória
fornece as versões base PT/EN; `CoreMailTemplateStore` permite guardar versões
em SQLite, publicá-las por compare-and-set, restaurar uma versão anterior e
auditar as alterações. A inicialização e o seed são operações explícitas. O
host pode injetar o store em `CoreTransactionalMailer` e no standalone; o
arranque só verifica o esquema. Os corpos são texto simples, as variáveis são
estritas e o HTML alternativo é escapado pelo Core.

Quando o host injeta explicitamente o store na composição standalone, a rota
`/dashboard/admin/core/mail-templates` oferece edição bilingue PT/EN,
pré-visualização sintética sem envio, publicação imutável com CAS e restauro
auditado. A página e todas as mutações exigem identidade Superadmin, permissão
`admin:core` e CSRF. Sem store opt-in, as rotas não são registadas.

Se o schema Core estiver registado mas a chave, a referência ou o segredo
estiver indisponível, o mailer permanece indisponível. Não usa credenciais de
ambiente como fallback nessa composição. Se Core Settings não estiver
composto, o fallback `from_environment()` existente mantém compatibilidade.

## Operação e limites

Os valores não secretos são lidos na composição; alterações têm efeito após
reiniciar/recompor a aplicação. O segredo é lido a cada operação de envio ou
verificação de autenticação, permitindo rotação sem manter password antiga na
memória do mailer. Nenhuma destas alterações inicia worker, valida conexão,
executa probe ou envia mensagens automaticamente.

Continuam pendentes a allowlist de destinatários, política de egress, API Core
genérica de email e outbox comum. A interface está implementada localmente, mas
ainda não validada no DEV publicado. Não ativar SMTP real até haver
política de destinos/egress, chave externa validada e teste autorizado num
ambiente isolado.
