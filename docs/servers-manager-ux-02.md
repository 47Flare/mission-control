# SERVERS-MANAGER-UX-02 — formulário e conectividade

## Implementado em 1.5.13

- Formulário responsivo em secções de Identificação, Conectividade, Autenticação, Sistema e Contas, dentro do Dashboard Shell existente.
- Nome, domínio/hostname, IPv4/IPv6 e descrição permanecem metadados do inventário. Guardar não realiza consultas nem ligações de rede.
- SSH é a única opção nova no perfil de conectividade; porta 22 é o valor inicial, com portas personalizadas. O catálogo de portas tem nomes e números, é administrado por rotas Superadmin/CSRF e está na persistência privada do plugin.
- Nova tabela auxiliar `server_port_presets`, criada idempotentemente junto da persistência, com `SSH:22` sem reescrever recursos. O schema principal mantém-se em 5 para que 1.5.12 continue a arrancar num rollback; a versão anterior ignora a tabela. Nome case-insensitive único; intervalo 1–65535; preset SSH reservado.
- Classificação `physical/virtual/VPS/external` removida da listagem principal e opcional em opções avançadas. Novos registos usam `unclassified`; atualizações que omitem o campo preservam o valor anterior.
- Propriedade removida do formulário e dos detalhes. Novos registos usam `unspecified`; atualizações preservam `internal/client/third_party` existentes. Nenhum contrato Registry publica este campo.
- Sistema operativo com opções Linux, Windows, FreeBSD, Outro e preservação da etiqueta já guardada.
- Fingerprint anterior apresentado como valor legado. Não é reinterpretado nem considerado validação de host key.
- O formulário informa a ausência de executor/secret store, mantém mensagem PT/EN, autorização backend e proteção CSRF.

## Capacidades indisponíveis e contratos necessários

### DNS A/AAAA

O SDK documenta `core.dns_resolver`, mas a versão encontrada na branch de contrato ainda não publicada aceita apenas MX, TXT e CNAME. Não foi criada consulta DNS direta no plugin. É necessário estender o resolver host-owned para A/AAAA, com limite temporal, validação IDNA, resultado limitado, TTL/instante da consulta, resolução apenas para apresentação e sem conexão automática. Ao iniciar uma ligação, o adapter tem de revalidar o destino resolvido no momento da conexão e recusar destinos fora da política do host para impedir rebinding/SSRF.

### SSH e autenticação por chave

O contrato atual não entrega executor SSH, parser de identidade de servidor nem operações para upload/secret por recurso. `context.settings.get_secret()` é configuração do plugin, não storage individual de chaves. `core.plugin_storage` (quando host-allowlisted) é armazenamento privado por plugin, mas não cifra segredos por si só e não é apropriado para chaves privadas. É necessário um port host-owned tipado para guardar/ler/remover um segredo associado a um resource ID, segredo nunca retornado ao browser, autorização Superadmin validada em cada chamada, auditoria sem valor, isolamento por conta, retenção/rotação e comportamento de falha fechada. O executor SSH deve aceitar apenas identidade de servidor previamente fixada (host-key fingerprint), contexto/conta e um perfil guardado; sem proxy de host/porta arbitrários enviados pelo cliente.

### WireGuard

Não foi encontrado contrato host-owned publicado para listar túneis WireGuard ativos e autorizados nem para executar conexões através deles. A SFTP Manager tem conceitos de agente/binding para SFTP, não para gestão SSH geral; esses dados não são reutilizados. É necessário um port tipado que devolva IDs opacos e estado/alcance de túneis permitidos ao Servers Manager, valide a associação de cada host ao túnel no backend, e execute operações sem exportar configuração/keys/peers. O plugin não cria túneis nem gere peers.

### Deteção do sistema operativo e teste

Dependem do executor SSH e do Secret Store por recurso acima. Até lá, o campo OS é administrativo e opcional; não há botão de teste ou promessa de ligação.

## Validação e limites

Os testes da versão cobrem a renderização PT/EN, defaults neutros, IPv6 direto, criação/edição sem perda de valores legados, catálogo de portas, migração aditiva, escolha de porta guardada, CSRF e recusa do papel cliente. A ausência dos ports de conectividade é intencionalmente fail-closed. Não foram feitos testes DNS, SSH, WireGuard, chave, fingerprint nem operações em servidores reais, pois não existe adapter oficial disponível neste checkout.

Não foi alterado o Core nem outro plugin. O snapshot Core desta worktree é anterior a `core.account_context`; por isso, a suite integrada deve correr com a branch de referência de contratos `mc-registry-state-01` (commit `abc178903667e3bc932605dde3207d070a928f5a`) e não com o diretório `core/` desatualizado que acompanha este checkout.
