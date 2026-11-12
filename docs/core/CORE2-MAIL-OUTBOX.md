# Core 2.0 — Outbox de email

## Estado

Primitivas aditivas, explícitas e laboratoriais. `create_core_app()` aceita
composição opt-in de portos scoped através de um serviço e bindings fornecidos
pelo host. Nenhum host de execução, rota Flask, fluxo de convites, worker ou
instância operacional os compõe nesta base. A importação do módulo não abre
bases de dados nem transportes; `initialize_schema()` só corre quando o host a
invoca.

## Composição e confiança

O host Core fornece `CoreMailOutboxStore`, um `OutboxKeyProvider`, política de
remetentes, política de destinatários e o transporte. A chave AES-GCM é
fornecida pelo host, nunca gerada nem persistida pelo outbox. O envelope
completo (incluindo destinatário, conteúdo, threading e `authorization_ref`)
fica cifrado; os metadados, tentativas e auditoria não guardam destinatário ou
corpo.

O Core deve entregar a cada plugin apenas `CoreMailService.scoped(producer)`.
Esse porto fixa o produtor e apenas enfileira. A autorização do remetente e do
destinatário é verificada na inclusão e novamente imediatamente antes da
submissão; a política de destinatário recebe a referência de autorização para
revalidar conta/ticket e revogações. O outbox não autentica atores nem decide
permissões. A segurança depende de o host não expor o serviço amplo ou o porto
de dispatch ao plugin.

Para hosts que usam `CoreServices.plugin_ports`,
`CoreMailService.scoped_plugin_ports(bindings)` produz um mapa imutável de
chaves de capacidade para portos de enqueue com produtor fixo. As chaves têm
de coincidir com `PluginSource.port_keys` de fontes confiáveis; o Plugin
Manager continua a aplicar essa allowlist. O helper não descobre plugins,
altera manifestos, concede destinatários ou expõe `dispatch_once`. O host é
responsável por selecionar explicitamente as bindings e só as compor quando
dispõe de políticas host-owned de remetente e destinatário. A API de bindings
é uma primitiva de composição usada por `create_core_app()`; rejeita bindings
sem fonte confiável ou sem allowlist. Continua a não estar ligada ao standalone
nem a um host de execução nesta base.

## Estado e recuperação

- `pending` pode ser reclamado atomicamente por um só consumidor (`BEGIN
  IMMEDIATE`); duplicados com mesma chave e mesmo envelope devolvem o recibo
  existente, enquanto reutilização com payload diferente falha.
- `claimed` tem lease e tentativa auditada.
- `accepted` significa aceitação pelo servidor de submissão, nunca entrega ao
  destinatário.
- `failed` é falha conhecida.
- `uncertain` é resultado ambíguo. Timeouts/exceções de submissão e leases
  expirados não são repetidos automaticamente.

Não há worker nem retry automático. A submissão tem um bloqueio explícito
`dispatch_enabled=False` por omissão; sem abertura deliberada pelo host,
`dispatch_once()` não reclama nem altera a mensagem. Quando ativado, continua a
ser uma operação explícita do host; o transporte é apenas uma dependência
injetada. O módulo não contacta SMTP sozinho. A fila não integra mecanismo de reconciliação humana
para resultados incertos nesta entrega.

## Inicialização e limitações

O comando administrativo
`python -m core.standalone upgrade-mail-outbox --instance-root <raiz> --key-directory <chaves>`
aplica o schema aditivo à SQLite standalone já inicializada. A keyring tem de
existir fora da raiz, estar protegida e conter uma chave ativa; o comando não
gera chaves nem cria uma base ausente. A operação é repetível, verifica
`integrity_check` e `foreign_key_check`, e nunca corre no arranque normal. HTML deve ser produzido
por templates Core validados antes da criação do envelope. Anexos, entrega,
ratelimits, gestão de chaves/rotação, reconciliação administrativa e integração
transacional com Support/Maily ainda não fazem parte deste módulo. O host
também ainda não compõe `CoreMailService` nem injeta o porto scoped no Registry.

Os testes usam SQLite temporária, chave sintética e transporte falso. Não
atestam autenticação real, autorização operacional, configuração Stalwart,
entrega SMTP nem ativação no DEV.
