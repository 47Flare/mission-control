# Maily independente — G30/G31/G31.1/G33-M

A auditoria G32-A não foi encontrada nos ficheiros locais acessíveis. O contrato normativo G33 consultado é `docs/core/PLUGIN_CONTRACT_V1.md`, versão Core API `1.1.0`, com implementação em `core/contracts.py` e `core/plugins.py`.

## Manifesto e ciclo de vida

O Maily implementa o lifecycle público do Core: `create_plugin()` devolve um objeto com `register(context)`, `initialize(context)` e `shutdown(context)`. A ativação é propriedade exclusiva do `PluginManager`; o Maily não tem `enabled=True` por omissão nem mantém um segundo registo Flask.

O host lê o manifesto estático `maily/plugin-manifest.json` sem importar código Maily e constrói `PluginSource` com o tipo público do Core e loader lazy:

```python
from core.contracts import PluginManifest
from core.plugins import PluginSource, lazy_module_factory
import json
from pathlib import Path

m = json.loads((Path('plugins/maily') / 'plugin-manifest.json').read_text())
source = PluginSource(
    PluginManifest(m['name'], m['version'], m['api_min'], m['api_max'], m['dependencies']),
    lazy_module_factory('maily.plugin'),
)
# Só ativar Maily se 'maily' constar na lista explícita enabled_plugins.
```

O manifesto declara compatibilidade exata Core API `1.1.0`. Sem ativação explícita, o Core não chama o loader e o código Maily não é importado. Quando ativado, o Maily valida `CoreServices.plugin_ports["maily"]` antes de importar ou registar blueprints. Se faltar uma porta, `register` falha antes de staged routes; o PluginManager marca apenas Maily como `failed`.

## Componentes

| Área | Módulos | Fronteira |
|---|---|---|
| Rotas e interface | `email_manager.py`, `settings.py`, templates | Blueprints registados por `PluginContext.add_blueprint`, com permissões Core explícitas |
| Domínios e validação | `maily/domain.py`, `maily/services/domains.py` | Regras do domínio Email |
| Caixas, quotas, aliases, credenciais | `maily/services/*` | Fachadas do único motor transacional existente |
| Adaptador Stalwart | `maily/adapters/stalwart.py` | Factory opcional; import/construção tardios; GET não ocorre durante import ou registo |
| Catálogo sintético | `maily/adapters/catalogue.py` | Fixture local sem rede |
| Contratos host/repositório | `maily/contracts.py`, `maily/core_adapter.py` | Portas tipadas, serviços injetados no lifecycle da blueprint |
| API consumidora | `maily/api.py` | `PublicEmailAPI` e DTO `EmailMailbox` sem IDs internos ou credenciais |
| Lifecycle/manifesto | `maily/plugin.py` | Implementação Core `CorePlugin`, sem bootstrap Flask alternativo |

## Contratos Core v1 e compatibilidade observada

O plugin declara compatibilidade de versão exata com Core API `1.1.0`; a compatibilidade estrutural das portas Maily também é validada antes de importar rotas. `CoreServices` fornece identidade, autorização, auditoria, segredos opcionais, delegação, contextos de cliente/alojamento e `plugin_ports`. A revisão confirmou que o contrato **não** define diretório de clientes, alojamentos, configuração geral de plugin nem repositório. Segredos opcionais são obtidos através de `SecretProvider`.

O host injeta a porta funcional tipada `MailyServices` em `CoreServices.plugin_ports["maily"]`. O plugin adapta auditoria a `AuditSink.emit` e configuração normal/segredos a `CoreConfig`/`SecretProvider`; repositório, diretório de clientes e alojamentos continuam portas funcionais Maily fornecidas pelo composition root. Não existe fallback a `clients.py`, sessão Flask antiga ou repositório implícito.

O mapa do Core central ainda mostra dois acoplamentos a resolver pelo Inter: `auth.py` importa/regista o blueprint e chama `email_manager.initialise()`, e `clients.client_module_has_resources('email')` importa `email_manager.client_domains()`. Esta worktree não altera Core. O plugin novo não depende desses callbacks para discovery/lifecycle, mas a remoção completa do acoplamento no bootstrap partilhado requer alteração e revisão do Inter.

## Repositório

`EmailRepositoryPort` define `transaction()` e `resolve_active_mailbox()`. O adaptador `SQLiteMailRepository` recebe uma factory do host, não abre base nem cria schema ao importar e mantém o contexto de commit/rollback da ligação. `initialize()` é deliberadamente no-op; schema e migrations pertencem ao host. O motor, rotas e adaptadores usam a unidade de trabalho fornecida pelo repositório. `PublicEmailAPI` usa a operação nomeada para resolver mailbox e revalida autorização antes e depois da consulta.

**Limitação pendente:** as consultas do motor e das rotas ainda usam SQL sobre o esquema existente através da unidade de trabalho SQLite. O ciclo de conexão e transação está atrás da interface, mas a abstração ainda não oculta todas as tabelas e consultas com métodos nomeados. A independência completa do modelo de persistência exige essa migração incremental. Não foram executadas migrations operacionais.

## API pública e Ticker

Consumidores usam apenas `maily.PublicEmailAPI.resolve_authorized_mailbox(...)`. A API aceita `view` e `manage`, nunca `send`; valida autorização/delegação e associação atual e devolve apenas endereço, domínio e quota. Não devolve IDs de cliente, IDs SQLite/Stalwart, linhas de base, credenciais ou mensagens.

O pacote não importa nem chama Ticker ou Support. A análise estática e os testes confirmam ausência de dependência circular. O Core atual não tem service registry para exportar automaticamente uma instância de API de plugin; o Inter deve compor `PublicEmailAPI` a partir do contrato público Maily no contexto do consumidor, ou acrescentar um service registry comum ao Core. Nenhuma alteração ao Ticker é necessária para esta interface.

## C7.1-F2 e travas

O código da validação C7.1-F2 permanece no Email Manager. A validação de apresentação mantém o endereço completo/local-part artificial aprovado separada da autorização operacional; esta alteração não alarga qualquer allowlist. A paridade do hotfix com a release publicada continua sem evidência independente.

`OPERATIONAL_WRITES_ENABLED=False`, `TEST_WRITE_AUTHORIZED=False`, `TEST_WRITE_SCOPE={}`, `C4_ATOMIC_ID_PRECONDITION_VERIFIED=False` e `MAIL_CONNECTION_TEST_ENABLED=False`. Não houve contacto com Stalwart nem operações reais.

## Testes

`tests/test_maily_plugin.py` valida criação lazy, porta namespaced, separação das políticas por método HTTP, endpoints sem colisões, configuração/secrets/auditoria pelas portas Core, initialize sem efeitos laterais, ausência de imports Ticker/Support, DTO sem IDs internos e resolução autorizada. `tests/maily_test_host.py` é exclusivamente um fixture para as regressões do bootstrap antigo; não é importado pelo pacote instalável.

Executar `dev/test.ps1` no Windows para a suite total. Testes Linux-only podem permanecer ignorados neste host; consultar o resumo da execução desta entrega.

## Manifesto seletivo G31

Inclui `maily/` (incluindo `plugin-manifest.json`), `email_manager.py`, `mail_lab_engine.py`, `settings.py`, `stalwart_write.py`, testes do plugin/fixture e este documento. Não altera Core, `auth.py`, `clients.py`, Ticker, Support, catálogo global, migrations operacionais ou worktrees alheias.

## Instruções ao Inter

1. Usar `PluginManifest` e `PluginSource` do Core, com `lazy_module_factory('maily.plugin')`.
2. Manter `maily` fora de `enabled_plugins` por omissão.
3. Completar no contrato Core público (ou numa composição tipada do host) as portas de diretório de clientes, alojamentos/domínios, configuração segura, CSRF e repositório Email.
4. Implementar um `EmailRepositoryPort` com operações nomeadas para journal, catálogo, limites e auditoria; migrar o SQL atual sem alterar transações/reservas/idempotência.
5. Remover do Core o import/callback para `email_manager.client_domains()` apenas após cobertura equivalente no Core e no Maily.
6. Expor a API pública Maily ao Ticker por um mecanismo de serviços do Core, sem importar o motor ou o esquema SQLite.
7. Manter as cinco travas fechadas e rever a paridade publicada de C7.1-F2 antes de qualquer ativação.
