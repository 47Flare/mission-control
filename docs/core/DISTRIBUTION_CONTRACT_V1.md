# Contrato de distribuições instaláveis de plugins — v1

Este contrato acrescenta proveniência de packaging ao Core API `1.1.0`. O
Plugin Manager e o Core API existentes mantêm-se únicos. Um manifesto válido,
por si só, não identifica o código Python que será importado.

## 1. Identidade obrigatória

Cada distribuição instalável deve declarar em `pyproject.toml`:

- `project.name` estável e único, autorizado no catálogo fechado do Core;
- `project.version` SemVer, igual ao `version` do manifesto;
- `requires-python` compatível com o runtime suportado;
- dependências Python necessárias, fixadas pelo lock da instalação;
- exatamente um entry point no grupo `47flare.core.plugins`, com o nome do ID
  do plugin e o valor de módulo/factory fixado pelo Core;
- package Python e recursos, incluindo manifesto e templates, dentro da wheel.

Exemplo:

```toml
[project]
name = "47flare-example-plugin"
version = "1.2.0"
requires-python = ">=3.11"
dependencies = ["Flask>=2.2,<4"]

[project.entry-points."47flare.core.plugins"]
example = "example_plugin:create_plugin"

[tool.setuptools]
packages = ["example_plugin"]
include-package-data = true

[tool.setuptools.package-data]
example_plugin = ["manifest.json", "templates/*.html"]
```

O `manifest.json` da distribuição deve ter `name="example"`, `version="1.2.0"`,
`entrypoint="example_plugin:create_plugin"`, `api_min`/`api_max` a incluir
`1.1.0`, dependências entre IDs de plugins e declaração de recursos/lifecycle
compatível com o Core Contract v1. `Requires-Dist` descreve pacotes Python;
`manifest.dependencies` descreve plugins Core. São conjuntos distintos.

## 2. Verificação do loader

Para um plugin instalado, o Core:

1. procura a distribuição pelo nome canonicalizado PEP 503 e rejeita ausência
   ou duplicação;
2. inspeciona o grupo `47flare.core.plugins` completo da distribuição candidata
   e exige exatamente o entry point permitido pelo catálogo, com valor idêntico
   ao catálogo Core e ao manifesto; qualquer entrada adicional é rejeitada;
3. rejeita se outra distribuição reclamar o mesmo nome de plugin, mas não
   confunde entry points distintos declarados por outras distribuições;
4. exige metadata, módulo, manifesto e restantes ficheiros do package no
   `Distribution.files` instalado;
5. verifica os hashes disponíveis no `RECORD` PEP 376 para metadata, código e
   recursos;
6. exige que os ficheiros estejam em `purelib`/`platlib` do interpretador e
   rejeita cópias do package em conflito no `sys.path` ou no import machinery;
7. carrega pelo `EntryPoint.load()` e compara a origem do módulo carregado com
   o ficheiro registado pela distribuição antes de invocar a factory.

Uma distribuição presente mas inválida nunca ativa fallback para o checkout.
O fallback de source tree está desligado por omissão e só pode ser pedido
explicitamente por hosts de desenvolvimento/laboratório. Não constitui uma
distribuição instalada. `RECORD` permite detetar alterações locais face ao
registo instalado; não prova quem produziu/publicou a wheel nem autenticidade da
origem. Essa confiança pertence ao processo de aquisição/allowlist e ao lock.

O Core não instala, atualiza nem executa automaticamente código arbitrário.
Entry points fora do catálogo aprovado pelo host, manifests inválidos, versões Core
incompatíveis, dependências Python ausentes e packages sombreados são recusados.
O instalador/lock é responsável por resolver marcadores PEP 508 e intervalos de
versão das dependências; o loader falha se faltar uma dependência obrigatória
sem marcador.

### Extensão aprovada pelo host

Desde G60, a configuração do composition root pode acrescentar distribuições
opcionais através de `core.PluginDistributionSpec` e
`create_modular_dashboard_app(additional_plugin_specs=...)`. O host declara,
fora do package do plugin, o ID, nome da distribuição, entry point, módulo,
manifesto, capabilities `port_keys`, scopes de leitura do Resource Registry,
políticas administrativas de recurso e política de inicialização. Esta lista é
uma aprovação local explícita; o package não pode criar nem ampliar a sua
própria allowlist.

O Core verifica cada spec com o mesmo resolver e importer de distribuições
verificáveis. IDs, distribuições ou roots de módulo duplicados/reservados são
recusados. A descoberta continua limitada às specs entregues pelo host: não há
varrimento de entry points arbitrários. Uma distribuição ausente ou inválida
não é importada e permanece indisponível; a composição pode continuar sem ela.
Instalar uma wheel não ativa o plugin. O host tem de aprovar a spec e selecionar
o ID em `enabled_plugins`; a ativação ocorre ao construir uma nova aplicação.
Desativação também exige nova composição/processo, sem hot-unload.

Isto permite adicionar plugins sem editar o código Core por cada ID, mas não
elimina a aprovação de configuração, a revisão da wheel ou a fixação de hashes
no processo offline de aquisição. `port_keys` são grants do host, não pedidos
autorizados pelo manifesto. O exemplo de configuração deve importar
`PluginDistributionSpec` do Core instalado e fornecer valores revistos pelo
administrador do host.

No standalone DEV, a entrada privada do plugin em `plugins.json` pode também
conter `resource_read_types`, `resource_read_relations` e
`resource_authorization_policies`. Estes campos são opcionais e host-owned;
não são lidos do manifesto nem do adapter do plugin. Uma política administrativa
declara operações para um par exato `(service_key, resource_type)`; cada operação
fixa permission, permissões exigidas, métodos e limites. O loader recusa políticas
duplicadas e, depois de validar o manifesto da wheel, recusa service keys, tipos
ou permissões que não estejam declarados pelo artefacto aprovado. A composição
Core mantém políticas independentes por serviço/recurso, sem wildcard nem
fallback. A remoção de uma política fecha a operação em novos pedidos.

## 3. Instalação, atualização e rollback

- Construir wheels em pipeline controlado, sem escrever na worktree do agente.
- Guardar a wheel aprovada, SHA-256, versão, commit de origem e lock de
  dependências como artefactos de release independentes.
- Instalar apenas artefactos explicitamente aprovados num ambiente isolado;
  não permitir que o processo web contacte índices Python.
- Atualizar um plugin de cada vez, confirmando Core API, entry point, recursos,
  dependências e testes. O Core só o seleciona após validação explícita.
- Preservar a versão anterior e o respetivo artefacto. O rollback reinstala essa
  distribuição e reinicia uma aplicação nova; não tenta hot-swap de módulos já
  importados nem altera dados/migrations.
- Tratar rollback de código e recuperação de dados como operações separadas.
  Um downgrade de wheel não reverte automaticamente alterações de esquema.

## 4. Estado G41

Activity, Ticker e SQL-Eler têm metadados de distribuição; Activity foi
construída e instalada numa venv descartável. A disposição de packaging de
Activity e Ticker foi alinhada com os packages colocados na raiz dos respetivos
projetos. SQL-Eler usa o import instalado `sql_eler`; o import do checkout
continua a ser `plugins.sql_eler`.

Filer e Maily ainda não têm `pyproject.toml` nesta base e, por isso, continuam
somente no modo source de desenvolvimento. Antes de serem distribuíveis,
precisam de package wheel próprio e entry point com este contrato. Não foram
alterados os seus módulos funcionais.

## 5. Limites de confiança

Os plugins partilham o processo Python do Core. A verificação de proveniência,
RECORD e shadowing reduz erros de seleção/instalação, mas não transforma plugins
em código sandboxed. Só instalar distribuições revistas e autorizadas. Os
hashes locais não substituem revisão, assinatura do repositório de artefactos ou
controlo de acesso à instalação.
