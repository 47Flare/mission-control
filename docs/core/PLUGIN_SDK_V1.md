# SDK mínimo de plugins 47Flare — v1

Estado desta base: **PARCIAL**. O contrato documental é v1.0 e o contrato de execução é Core API `1.1.0`; manifesto, rotas, políticas, CSRF, lifecycle staged e loader verificado estão implementados na biblioteca e exercitados em laboratório. O catálogo de distribuição continua aprovado explicitamente pelo host. A G61/G62 acrescentam gestão laboratorial de estado e instalação offline, sem transformar o processo Web num instalador operacional. Não existe descoberta automática, hot-unload nem sandbox de processo. A standalone publicada mantém composição e catálogo vazios; não ativa plugins opcionais.

Consulte `PLUGIN_DOCUMENTATION_INDEX.md` para a matriz completa do que está implementado ou apenas especificado e `PLUGIN_MIGRATION_GUIDE_V1.md` para adaptação de módulos BO.

## Estrutura mínima

O exemplo executável está em `sdk/examples/47flare_example_plugin/`:

```text
pyproject.toml
flare_example_plugin/
  __init__.py
  manifest.json
```

O `pyproject.toml` declara a distribuição, versão, Python mínimo, dependências e exatamente um entry point `47flare.core.plugins`. O manifesto repete a identidade/versão e declara a janela Core. Dependências Python (`project.dependencies`) não são dependências entre plugins (`manifest.dependencies`).

Uma factory pública `create_plugin()` devolve uma implementação com `register(context)`, `initialize(context)` e `shutdown(context)`. Em `register`, usar somente `PluginContext`: políticas por endpoint/método e menu PT/EN. O host aplica autorização e CSRF; autorização permitida não dispensa CSRF. Não importar `auth.py`, não criar registry próprio e não aceder diretamente a serviços operacionais.

## Construção

Com Python compatível e os requisitos de build disponíveis localmente:

```powershell
Set-Location C:\path\to\47flare-checkout
& .\sdk\build_example.ps1 `
  -PythonPath C:\path\to\python.exe `
  -WheelOutputDirectory C:\path\to\external\example-wheel
```

Substitua os caminhos de exemplo por caminhos existentes no seu ambiente. O checkout indicado deve conter o diretório `sdk/`; a saída da wheel deve ficar fora do checkout.

O script exige as versões exatas em `sdk/requirements-build.txt` já presentes no interpretador indicado, fixa `SOURCE_DATE_EPOCH`, aponta `TEMP/TMP` para a saída autorizada e chama pip com `--no-index`; não instala dependências nem contacta PyPI. Com o mesmo source, Python e build lock, o resultado esperado é uma wheel determinista `47flare_example_plugin-1.0.0-py3-none-any.whl` com SHA-256 impresso. Guarde a wheel fora da worktree; não a versione.

## Instalação e validação

Instalar apenas em venv descartável, com Flask vindo de uma wheelhouse aprovada:

```powershell
python -m venv .venv-example
.\.venv-example\Scripts\python.exe -m pip install --no-index --find-links C:\path\to\approved-wheelhouse Flask==2.2.5
.\.venv-example\Scripts\python.exe -m pip install --no-index --no-deps dist\47flare_example_plugin-1.0.0-py3-none-any.whl
.\.venv-example\Scripts\python.exe -m pip check
```

A instalação de uma wheel não a torna automaticamente confiável ou ativada. O host tem de aprovar a identidade e composição. O Core aceita uma extensão declarativa host-owned ao catálogo estático através de `PluginDistributionSpec`; esta extensão continua a usar o resolver, validador e importer verificados existentes. Não varre entry points arbitrários e a instalação nunca aprova a própria distribuição.

Exemplo de aprovação e ativação explícitas:

```python
from core.dashboard import create_modular_dashboard_app
from core.plugin_sources import PluginDistributionSpec

example = PluginDistributionSpec(
    name="example",
    distribution_name="47flare-example-plugin",
    entry_point_name="example",
    entry_point_value="flare_example_plugin:create_plugin",
    module_name="flare_example_plugin",
    manifest_path="flare_example_plugin/manifest.json",
)
app = create_modular_dashboard_app(
    secret_key=host_session_key,
    services=host_services,
    additional_plugin_specs=(example,),
    enabled_plugins={"example"},
)
```

`host_session_key` e `host_services` são fornecidos pelo composition root confiável. O plugin não escolhe `enabled_plugins`; o administrador/host controla esse estado. A composição sem o spec deixa o plugin ausente, e a composição com o spec mas sem o ID em `enabled_plugins` deixa-o instalado e desativado.

Depois de instalar a wheel e de ter a checkout Core na raiz de importação, executar no interpretador da venv:

```powershell
python sdk/tests/test_installed_example_plugin.py
python -m pip uninstall -y 47flare-example-plugin
python sdk/tests/test_example_core_absent.py
```

O primeiro harness verifica o package instalado pelo resolver normal, aplicação Core, factory, menu, autorização, CSRF, estado desativado e incompatibilidade. O segundo é executado depois da remoção física e verifica que o Core continua saudável sem imports/rotas do exemplo.

O exemplo demonstra a API e o teste de distribuição usa `PluginDistributionSpec` para validar o package instalado. A aprovação ainda é declarada pelo host (configuração/código de composição confiável); não existe descoberta automática ou instalação através do Dashboard. Não utilizar o exemplo como plugin operacional.

## Segurança e lifecycle

- Python plugin corre no mesmo processo do Core. Não há isolamento contra código malicioso.
- RECORD detecta divergência local face aos hashes registados; não autentica publicador nem artefacto.
- Só instalar wheels adquiridas e revistas por canal aprovado; fixar hash no lock.
- A desativação é aplicada numa nova composição antes do arranque. Depois do registo de blueprints não há hot-disable seguro; reiniciar/criar uma aplicação nova sem o plugin.
- O Core não instala packages por upload nem executa resolver de dependências na aplicação.
- A prova de autor independente da G62 está em `sdk/independent_demo/`: demonstra package, manifesto, factory, permissões, rota, instalação offline numa venv descartável, composição explícita pelo host, CSRF e ausência física. O relatório de origem regista exatamente os materiais públicos utilizados; a prova continua laboratorial e não autentica o publicador.
- A página `/dashboard/admin/plugins` e o store SQLite G61 são **laboratoriais**. O host tem de fornecer explicitamente o store e um `FLAREBO_PLUGIN_STATE_ROOT` absoluto, isolado e dedicado; a fábrica exige `FLAREBO_LAB="1"`, e o esquema só é criado por chamada explícita do host. O store não usa a base de dados de clientes nem as bases operacionais.
- Só uma identidade autenticada com papel `superadmin` e autorização Core positiva `admin:plugins` pode consultar ou alterar o estado. Todos os POST validam o token CSRF do host. Cliente, delegado, ausência de identidade, autorização recusada e token inválido são recusados no backend.
- O catálogo administrável vem apenas de IDs confiáveis do host e de fontes aprovadas; cada linha distingue instalação, compatibilidade, dependências, estado atual, estado desejado, estado aplicado e alteração pendente. Uma distribuição ausente ou incompatível não pode ser ativada por esta interface. Nenhum pedido HTTP instala, atualiza, remove ou executa wheels/código.
- Uma alteração valida revisão concorrente, chave de idempotência, dependências e ator; persiste o estado desejado e um evento durável. A identidade do administrador é guardada como pseudónimo HMAC, não como subject em claro; erros são códigos sanitizados. A operação fica pendente até uma composição nova verificar o snapshot e o confirmar por compare-and-set. Uma composição obsoleta falha fechada e não é devolvida como utilizável.
- A composição em curso nunca é alterada. Não há hot-unload, reinício de serviço nem promessa de preservação de requests além do ciclo normal do host. A desativação/reativação demonstrada nesta candidata é por criação explícita de uma nova aplicação sintética, utilizando as distribuições já instaladas e aprovadas pelo host.
- A gestão administrativa operacional, instalação/atualização/remoção de packages, reinício de processos e recuperação operacional permanecem **PLANEADAS/BLOQUEADAS**. A presença de um plugin no catálogo ou o seu estado aplicado em laboratório não prova capacidade operacional, paridade com publicação ou autorização para ativação real.

## Exemplo

`/example` devolve `{"plugin":"example","status":"ok"}` e exige `example:view`; não expõe dados de identidade. `POST /example/action` exige `example:manage` e o guard CSRF central. A rota aparece no menu só porque o manager publicou a entrada; o menu nunca é controlo de autorização.
