# Core Domain Ownership V1

**Estado:** código Core de ownership está composto no DEV; a capability
`core.domain_ownership` continua read-only e requer aprovação host-owned
individual por plugin. A preparação de migração descrita em
[`DOMAIN_OWNERSHIP_MIGRATION_V1.md`](DOMAIN_OWNERSHIP_MIGRATION_V1.md) é uma
candidata local ainda não publicada. Não executar migração ou cutover com base
neste documento.

## Finalidade e limites

O Core mantém a associação administrativa entre um domínio canónico e uma conta.
Esta associação identifica a conta que gere o domínio no Mission Control; não é
uma declaração de propriedade legal e não provisiona DNS, alojamento, certificados,
mailboxes ou monitorização. Os serviços continuam a ser donos da respetiva
configuração operacional.

O Core não importa nem migra associações automaticamente por nomes, labels,
hostnames, sufixos ou relações inferidas. Um Superadmin associa um domínio à conta
selecionada com motivo e confirmação explícita. Um cliente só pode pedir a
associação na conta autenticada e esta só fica ativa depois de demonstrar controlo
por DNS TXT. Um domínio ativo não pode ser associado a outra conta sem uma
transferência administrativa explícita.

## Normalização

- Aceita um nome DNS completo (FQDN), não um URL, wildcard, IP ou caminho.
- Converte IDN para ASCII IDNA, minúsculas e remove um ponto final opcional.
- Não infere que `example.test` inclui `www.example.test` ou qualquer subdomínio.
- A chave canónica tem unicidade global no Core.

## Persistência e estado

O candidato guarda o registo central em `domain-ownership.sqlite3`, dentro da
instância privada standalone, separado da base operacional `standalone.sqlite3`.
O ficheiro é regular, sem symlink, com modo privado para o utilizador do Core.
As transições são transacionais e mantêm histórico próprio com ator pseudonimizado.

Estados: `pending_verification`, `active`, `expired` e `unlinked`. Um pedido
expira ao fim de 24 horas. O token aleatório é apresentado uma vez ao cliente e
apenas o seu SHA-256 é persistido. A validação consulta exclusivamente o TXT
`_47flare-verify.<fqdn>` através de `core.dns_resolver`, exige igualdade exata,
revalida a conta e consome o token atomicamente. O token tem utilização única e
dez provas falhadas encerram o pedido. O Core não envia tokens por URL nem os
regista na auditoria.

## Interfaces Dashboard

- Superadmin: `/dashboard/admin/core/accounts/<account_id>/domains`.
- Cliente: `/dashboard/client/domains`.

Todos os POST exigem CSRF. Superadmin é validado no backend; cada operação
administrativa verifica também `admin:accounts:view` sobre a conta indicada. A
transferência valida autorização para a conta de origem e destino, exige motivo
e confirmação do domínio e desassocia ligações antigas, sem apagar recursos dos
plugins. A remoção preserva o registo central como `unlinked`.

O cliente não envia account ID. A conta vem da identidade e do contexto selecionado,
e a operação exige serviço `domain-watcher.domains` ativo e permissionamento
`domain-watcher:view` ou `domain-watcher:add` conforme a ação. Não há endpoints
de provisionamento.

## Ligações a recursos existentes

O Superadmin pode ligar explicitamente um domínio ativo a recursos existentes
de Domain Watcher ou Maily, sem provisionar nem alterar esses recursos. Foram
confirmados os contratos nas fontes dos plugins: Domain Watcher 0.2.6 declara
`domain-watcher.domains`, tipo `domain` e `metadata.fqdn`; Maily 1.8.1 declara
`maily.email`, tipo `maily.domain` e `metadata.domain`. O Core exige provider,
epoch, conta, tipo, serviço ativo e igualdade exata do FQDN canónico com o campo
allowlisted específico de cada tipo, usando
`resolve_active_resource_metadata`. Transferências/desassociações desligam as
referências Core sem apagar recursos nem alterar configuração nos plugins.

Não foi confirmado um tipo de recurso de domínio correspondente no manifesto do
Servers Manager consultado; não há binding de alojamento nesta versão. Acrescentá-lo
exige contrato e coordenação com o responsável do plugin.

## Capability read-only para plugins

O host compõe `plugin_ports["core.domain_ownership"]` com uma vista delimitada por
`for_plugin(plugin_id)`. Uma chamada pode listar somente para a conta do contexto
cliente atual ou para um `ClientContext` validado pelo resolver administrativo.
Cada leitura revalida identidade, autorização, serviço ativo e plugin ativo. Para
um cliente, a resposta inclui apenas domínios que já tenham uma ligação ativa ao
plugin chamador. A resposta nunca inclui token DNS, motivo administrativo, ator ou
histórico. Os resource IDs são expostos apenas dentro da ligação do plugin
autorizado.

O host ainda tem de aprovar `core.domain_ownership` individualmente para cada
plugin no catálogo privado. Domain Watcher e Maily não foram alterados por este
trabalho; até ao seu acordo e declaração no manifesto, esta capability não lhes é
entregue. O mapa inicial de permissions/services é mantido no Core para impedir
que um plugin escolha livremente a permissão ou serviço usados na revalidação.

## Auditoria

As operações administrativas e de cliente emitem eventos sanitizados pelo
`context.services.audit.emit` existente. Os eventos incluem categoria, resultado
e um identificador da operação; o sink oficial calcula a referência do ator e a
correlação do pedido. Não são enviados domínio, IDs de conta/recurso, token,
body, cookie ou credenciais ao sink geral. A base privada mantém histórico
operacional com FQDN e motivo administrativo, acessível apenas através das rotas
Core autorizadas.

## Configuração e compatibilidade

Não existe quota de domínios nesta versão: nenhum limite comercial é inferido ou
fabricado. Os limites técnicos do pedido, página, token, DNS e prova são guardrails
fixos do protocolo. A feature não altera contratos de plugins já instalados nem
os dados existentes do Resource Registry. Dados prévios só serão associados por
decisão explícita do Superadmin.

Para ativar o port num plugin, o responsável deve confirmar o contrato e declarar
`core.domain_ownership` no seu manifesto; depois o host aprova a capability para
esse plugin e só então o contexto desse plugin recebe a vista. Não adicionar a
porta globalmente a plugins já ativos sem essa aprovação.

## Verificação

Os testes Core exercitam normalização, unicidade por conta, isolamento A/B,
confirmação administrativa, hash e utilização única de token, expiração, tentativas
limitadas, ligação explícita, transferência, CSRF e autorização da conta de origem
e destino. A verificação pública exige também um domínio DNS de laboratório
controlado; testes com DNS falso não provam propagação DNS real.
