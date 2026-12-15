# 47Flare Maily

## Maily 1.8.5 — gestão de aliases pelo cliente

O cliente com `email:manage` pode pedir a criação ou remoção de aliases apenas
na sua caixa associada. O Core autoriza `email:manage` para o ID Registry exato
da caixa e do domínio; serviço, entitlement, associação, sessão e recursos
ativos são revalidados antes e depois do efeito. O journal existente fornece
idempotência, exclusão de operações pendentes e reconciliação. A rota é
renderizada apenas quando a allowlist host-owned exata e todos os gates JMAP
estão ativos. Esses gates continuam falsos por omissão; esta versão não ativa
qualquer escrita nem executa chamadas reais ao Stalwart.

## Maily 1.8.4 — endereços adicionais por caixa

A vista do cliente apresenta endereços secundários do Stalwart somente quando
pertencem à mesma caixa associada e a um domínio ativo da mesma conta. A lista
é limitada a 100 endereços, traduzida em PT-PT/EN e continua estritamente de
leitura.

## Maily 1.8.3 — associações administrativas no Resource Registry

A vista de detalhe de domínio força a quebra de nomes longos, endereços e
valores DNS para manter o conteúdo dentro do Dashboard Shell em ecrãs estreitos.

## Maily 1.8.0 — administração por cliente

A administração Superadmin apresenta listas filtráveis de clientes, domínios e
caixas, com navegação explícita entre os recursos associados. Utilização medida
no Stalwart, quotas atribuídas, limites de email contratados e armazenamento
global Core são apresentados separadamente. Associações e limites acima do
contrato são assinalados; leituras incompletas permanecem desconhecidas.

Idioma PT-PT/EN usa a preferência global request-bound do Core. Tema e controlos
de preferência continuam a pertencer ao Dashboard Shell; Maily não implementa
seletor nem armazenamento próprios. Operações das caixas ficam recolhidas até
serem abertas e mantêm os contratos de autorização existentes.

## Core customer storage (1.7.7)

An authenticated Superadmin can explicitly publish read-only Stalwart mailbox
measurements from the existing email service view. The provider resolves only
active Maily associations to canonical Registry resource IDs, revalidates the
selected Core service and association for each record, and sends current usage
and each mailbox's Stalwart-assigned quota through the scoped
`core.customer_storage` port. A measured `0 B` remains zero; missing or invalid
usage is reported unavailable, never zero. The package storage entitlement is
not copied to every mailbox, which would duplicate it in Core's assigned-storage
aggregate. This action does not modify mailboxes, quotas or Stalwart
configuration. Before publishing it resolves each existing active association
with the Registry's read port; when the Core no longer recognizes the stored
Registry ID after provider lifecycle changes, it re-registers only that same
association and stores the canonical current ID. It creates no customer
association. Core rechecks provider approval, resource ownership, service and
account lifecycle for every measurement.

Installable plugin distribution for Mission Control Core API 1.1.0.

The plugin entry point is `maily.plugin:create_plugin`, also published in the
`47flare.core.plugins` entry point group. The host controls plugin
activation and supplies a host-owned bundle matching the `MailyServices` port
shape through `CoreServices.plugin_ports["maily"]`. The host can construct
that bundle without importing Maily; the plugin creates its internal DTO only
after Core's verified package loader activates it.

The wheel contains the Maily handlers, transactional engine, adapters, plugin
manifest and namespaced templates. It does not contain Dashboard root modules,
Core, Ticker, Support Center, credentials or operational data. Flask and
Requests are runtime dependencies; no Core or Ticker package is required.

The Stalwart adapter targets the documented 1.1.0 JMAP management API. Its
read catalogue covers domains, user accounts, aliases, quotas, readiness,
advertised capabilities and mailing-list identity. The JMAP write adapter
implements domain and mailbox creation and supported account updates behind
two closed operational flags. Mailbox creation uses a password-free operation
journal, rechecks the Core domain assignment before local association, and
offers read-only replay for uncertain outcomes. Mailing-list management is
global-superadmin only. It creates lists, replaces recipient sets and deletes a
list only after typed address confirmation. Recipient addresses are requested
only for that view while both write gates are enabled; the operation journal
keeps a hash of the requested set rather than member addresses. Lists are not
exposed to clients without a Core list grant/entitlement contract.
Domain creation and enable/disable use actor-keyed operation journals and
read-based reconciliation. A confirmed new domain is added to the Maily
catalogue without a client assignment; ownership and email service assignment
remain Core operations. Replaying an uncertain mutation uses the same key and
never resends the write. Domain deletion is global-superadmin only, requires
typing the exact domain, and blocks Core assignments, local accounts, remote
accounts, aliases and mailing lists. Deletion has its own journal; uncertain
replays check for the domain's absence without resending the delete.
Enterprise-only tenants, stored telemetry, and SCIM are outside the free-edition
MVP.

The manifest reserves `maily.domains.list`, `maily.mailboxes.list`, and
`maily.diagnostics.read` as descriptive `ai_actions` metadata for a future Kiki
integration. These actions have no handlers or executor. The typed
`assistant_actions` contract is experimental and is intentionally not exposed.

The verified Core loader does not promise `__file__` for imported modules;
Maily resolves templates and packaged metadata through `importlib.resources`.
The manifest declares the Core plugin settings schema. At runtime Maily prefers
the host's plugin scoped `context.settings` view and keeps a fail closed
compatibility path for the earlier `CoreConfig` and `SecretProvider` contract.
The JMAP write workflows and opaque string IDs are covered by synthetic tests,
but no real write has been exercised against Stalwart 1.1.0. A superadmin route
for account quota, aliases, suspension, guarded deletion and password reset is
present. Operations use a separate actor-keyed journal with read-based
reconciliation; replaying an uncertain request does not resend it. Passwords
are never stored in that journal, and reset acceptance does not claim a tested
login. The operational flags remain false.
The generic plugin settings UI is now published in the standalone DEV Core,
but this Maily package has not been installed or activated there; its scoped
settings adapter has only been exercised against synthetic Core fixtures. The
published Plugin Contract does not provide isolated plugin storage. The
unpublished Atlas `core.plugin_storage` capability supplies a private SQLite
store and leaves versioned schema migrations to the plugin. Request,
authorization, laboratory and remote-operation paths now resolve account and
email-service ownership through injected host ports; Core table SQL remains
only inside the explicit legacy compatibility adapter. The schema DDL no
longer creates Core foreign keys or triggers, and its private-database shape is
covered by a synthetic initialization test. Maily still needs a versioned
migration runner and a repository adapter bound to `core.plugin_storage` before
activation in that host. A host port that checks whether any Core service
claims a domain is also required to preserve safe domain deletion. A second
host port must return an immutable email-service association ID that changes
when a grant is removed and recreated. Maily binds each verified mailbox to
that ID and hides old or unbound records. The legacy Core has no such ID, so its
adapter cannot guarantee revocation after an unobserved transfer cycle; the
modular host must provide the stronger contract. Do not run the legacy schema
initializer from `initialize` or requests.

Server endpoint configuration remains
restricted to the current approved 47Flare Stalwart hosts; a generic
endpoint/egress resolver and per customer list grants are still Core
integration gaps. Stalwart writes remain locked by default, with only the
separately scoped M6.3 synthetic lab grant available for its exact resources.
The authenticated DEV has confirmed JMAP reads and creation of the synthetic
lab mailbox; those checks do not prove every mutation. Importing the
distribution and initializing the plugin do not contact Stalwart or run
migrations. See `docs/maily-stalwart-compatibility.md` for the capability matrix
and test limits.

Version 1.7.5 displays an account as suspended only when Stalwart reports
`authenticate` explicitly disabled; inherited permissions remain
undetermined, and status controls are withheld until the state is known. Mailbox
operation failures show a sanitized correlation ID, phase and stable reason
code to Superadmins and emit correlated metadata through the Core audit/log
adapter. Contracted mailbox and storage ceilings, current allocation and
available storage are presented from active service and mailbox associations.
DKIM key management remains read-only: the UI displays the server-provided zone,
selectors, public keys and DNS diagnostics without requesting private keys.
