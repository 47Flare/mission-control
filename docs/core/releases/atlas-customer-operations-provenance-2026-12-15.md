# Proveniência do DEV — início da experiência cliente

**Leitura observada:** 15-12-2026, pelo comando read-only `dev/plugin-dev.ps1 status`.

## Release e composição observadas

- Core release ativa: `atlas-maily-registry-read-scopes-6511def`, source commit `6511defc634b6199161b028b9cd88c7c40a6f341` (a referência `cebe89db923b11eff41d901646e457554fa30e6b` é ancestral e não o commit ativo atual).
- Core e worker: `active`; health público: HTTP 200.
- Prefixo da composição: `a99c63b9e2a7`; os nove plugins listados abaixo tinham `Desired=true` e `Applied=true`.

| Plugin | Versão observada |
|---|---:|
| Accounting Manager | 0.1.10 |
| Backup Manager | 1.3.3 |
| Core2 Reference | 1.0.0 |
| Domain Watcher | 0.2.9 |
| Maily | 1.8.3 |
| Servers Manager | 1.5.16 |
| SFTP Manager | 0.3.5 |
| SQL Manager | 0.7.27 |
| Ticker | 1.4.5 |

## Evidência de código e artefactos

| Componente | Source publicado | Evidência do payload instalado | Limite da evidência |
|---|---|---|---|
| Core | `6511defc634b6199161b028b9cd88c7c40a6f341` (`feat(core): approve exact Maily registry read scopes`) | A release ativa e a relação de ancestralidade identificam o commit fonte. | O status não atesta hashes de todos os ficheiros da release. |
| Maily 1.8.3 | `ddee62e92eb7a5a030a9031471ee57f986a70f0b`; artefacto aprovado documentado como SHA-256 `305430d8abd86f54fa802fe4d7ae9b7210fd1635c2a40efdced081d9ea0b779c` | Comparação anterior, independente, encontrou 48/48 ficheiros de pacote registados iguais ao source; digest agregado do payload: `ca2cd3cb3f717777cb22b71c2d2f0aefd54199a04ebb2df65e842454aa153ebc`. | O receipt host não fornece o SHA do arquivo wheel instalado. O hash de uma reconstrução local diferiu por metadata de arquivo/build; não declarar igualdade do arquivo completo. |
| Domain Watcher 0.2.9 | `42c8b88856c6ed22cac8bf328bff48ed5ff93216`; artefacto aprovado documentado como SHA-256 `aa95ee29ec1313e28a953339dd11330a03e9797b6091f2d771e13981bda0dfbd` | Comparação anterior, independente, encontrou 24/24 ficheiros de pacote registados iguais ao source; digest agregado do payload: `c35f8a3919ba449785ea6761c902249f7d46e24ec3470dcb29ad8d1a99f8a00f`. | O receipt host não fornece o SHA do arquivo wheel instalado. Não declarar igualdade do arquivo completo. |
| Restantes 7 plugins | Versões e `Desired/Applied` constam da leitura acima. | Ainda não existe nesta reconciliação evidência suficiente, plugin a plugin, que ligue receipt instalado, commit fonte publicado e SHA do artefacto aprovado. | A versão exibida não identifica univocamente commit nem arquivo. Proveniência pendente; não reconstruir nem atribuir commit por inferência. |

Os hashes de artefacto de Maily e Domain Watcher são os digests documentados dos artefactos aprovados; não são a prova de que esses mesmos bytes ZIP estão no host. A comparação 48/48 e 24/24 refere-se aos ficheiros de pacote observados no ambiente instalado e aos blobs do source. Não abrange por si só metadata de ZIP, `RECORD`, ficheiros gerados, dependências ou atestação do arquivo. O instalador/status atual não expõe recibo de hash do wheel instalado.

## Consequência para esta etapa

O desenvolvimento novo parte do Core ativo `6511defc634b6199161b028b9cd88c7c40a6f341`, não de `cebe89d` nem de uma branch antiga. O snapshot não autoriza assumir que todos os plugins estão byte-a-byte reconciliados. Para os sete plugins sem proveniência comprovada, obter o receipt/payload digest pelo mecanismo oficial antes de atualizar esses pacotes. A tarefa atual altera apenas o Core genérico e Maily; não modifica os outros plugins.

O Stalwart efetivamente instalado em DEV ainda não tem versão/capability report verificado. Os documentos de compatibilidade referem Stalwart 1.1.0 como alvo, mas isso não prova a versão do servidor em execução. As operações de escrita Maily permanecem por operação, bloqueadas até recolher informação administrativa read-only e validar cada contrato contra a versão real; nunca consultar nem imprimir credenciais do fornecedor.

As referências upstream consultadas em 15-12-2026 documentam Stalwart 1.3.0 (14-12-2026) e descrevem `x:Account/set` para criar/atualizar/remover contas, aliases, reset administrativo de password com `sysAccountUpdate`, quotas de conta incluindo `maxDiskQuota`/`maxMailboxes`, `x:Domain/set`, e geração/leitura de `dnsZoneFile`. Estas fontes demonstram capacidade do produto upstream, não compatibilidade nem versão da instância DEV. Antes de ativar cada ação, a Maily deve comparar as capabilities reais da sessão autenticada e uma leitura host-owned da versão instalada; a gestão de DNS deve continuar separada de publicar DNS no fornecedor.

Referências upstream: [releases](https://github.com/stalwartlabs/stalwart/releases), [gestão de contas](https://stalw.art/docs/auth/accounts/manage/), [objeto Account/JMAP](https://stalw.art/docs/ref/object/account/), [objeto Domain/JMAP](https://stalw.art/docs/ref/object/domain/), [quotas](https://stalw.art/docs/auth/authorization/quotas/) e [registos DNS](https://www.stalw.art/docs/install/dns/).

## Missões e propriedade

- **Core:** declarar `domain_key` opcional e aditivo nos tipos Resource Registry; fornecer uma projeção de domínio/serviços limitada ao contexto ativo da conta; manter autorização e estado do Registry como autoridade; definir apresentação e padrões comuns de cliente. Não implementa CRUD de email nem conhece operações Stalwart.
- **Maily:** registar domínios/caixas como recursos do Registry e consumir a projeção da conta; implementar cada operação de email com autorização Core, entitlement, auditoria, idempotência, concorrência, validação do fornecedor e confirmação read-after-write. Não manter uma relação de conta/domínio contraditória nem guardar credenciais administrativas na UI/Core.
- **Interface partilhada:** contratos em `CUSTOMER_EXPERIENCE_CONTRACT_V1.md` e `PLUGIN_RESOURCE_DISCOVERY.md`. A experiência cliente só apresenta ações realmente suportadas e autorizadas.

## Procedimento de reconciliação restante

Para cada plugin sem evidência: obter o status oficial e receipt host-owned; confirmar source commit publicado e antecedência da branch de origem; verificar o SHA do artefacto aprovado; comparar `RECORD`/payload instalado com os membros do artefacto e com os blobs do commit; registar separadamente version, source commit, archive SHA e payload digest. Se o host não tiver receipt de arquivo, assinalar `archive_hash_attested=false` e reportar apenas payload match, nunca inventar uma atestação retroativa.
