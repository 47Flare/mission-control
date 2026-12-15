# Core Domain Ownership V1

**Estado:** implementado no Core DEV, inicialmente publicado em
`atlas-resource-registry-admin-cebe89d` e revisto/estendido em
`atlas-client-experience-core-1e231b1`; o reforço append-only está em
`atlas-domainer-append-only-e7dc804`. O contrato não altera manifests de
plugins. A integração de cada plugin exige aprovação host-owned da capability e
coordenação com o respetivo responsável.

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

Depois do marcador atómico de cutover, a fonte desta vista é exclusivamente o
provider Domainer aprovado; indisponibilidade falha fechadamente, sem fallback
para o inventário Core. O Core valida cada chamada antes e depois do provider:
identidade, contexto de conta, plugin ativo, associação e permissão do serviço
concreto. Cada ligação devolvida pelo provider para o plugin chamador é verificada
no Resource Registry por conta, provider, service ID resolvido pelo Core, tipo,
ID, estado e época atuais. O Core compara ainda a metadata de domínio allowlisted
(`fqdn` para `domain-watcher`, `domain` para `maily`) com o domínio retornado.
Links malformados, repetidos, desconhecidos, revogados, pertencentes a outra
conta ou inconsistentes falham fechadamente.

O host aprova `core.domain_ownership` individualmente para cada distribuição no
catálogo privado; um manifesto não se autoaprova. O mapa Core associa
`domain-watcher` a `domain-watcher:view` / `domain-watcher.domains` / `domain` e
`maily` a `email:view` / `maily.email` / `maily.domain`, impedindo o plugin de
escolher permissão, service key ou tipo usados na revalidação. Maily ainda não
declara nem consome esta porta: o plugin usa o contrato `hosting` para
`domain_email_authorized`, enquanto `maily/core_limits.py` resolve
`maily.email` e consulta `core.service_entitlements` no contexto de cada pedido.
O bridge de leitura Core já suporta e valida um link Registry Maily, mas a
integração funcional de domínios de email com a fonte canónica Domainer exige
alteração e revisão próprias do plugin Maily antes do cutover.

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
