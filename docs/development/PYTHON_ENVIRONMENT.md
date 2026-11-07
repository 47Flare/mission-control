# Ambiente Python do Mission Control

## Preparação no Windows

Usa Git, PowerShell e CPython 3.12. A G9 validou Python 3.12.14 em Windows x64. A configuração Linux do Filer também indica 3.12. Outras versões de Python e a execução dos scripts noutros sistemas ficam por validar.

A partir da raiz da worktree:

```powershell
.\dev\setup.ps1
.\dev\test.ps1
```

Se `python` resolver para o alias da Microsoft Store ou para outra versão, fornece o executável com `-Python` ao primeiro comando. A segunda chamada usa sempre `.venv/Scripts/python.exe`. Cria uma `.venv` em cada nova worktree. A pasta é ignorada pelo Git e o ambiente não é portátil entre worktrees.

## Dependências

[requirements-dev.txt](../../requirements-dev.txt) fixa as versões diretas e transitivas do laboratório. Flask e Werkzeug fornecem a aplicação e o cliente de testes. Authlib é usado no OAuth, Requests no transporte do Filer e tzdata nas zonas horárias. A suite usa unittest, SQLite e tempfile da biblioteca padrão. A G9 manteve as versões diretas já fixadas e fixou tzdata e as dependências transitivas nas versões resolvidas e verificadas em Windows. O ficheiro descreve o ambiente de desenvolvimento e testes. O runtime publicado tem um ciclo de validação próprio.

A preparação instala wheels a partir do PyPI público, verifica compatibilidade com `pip check` e apresenta as versões instaladas. O acesso ao índice público é exclusivo da preparação. O comando de testes não instala pacotes. O laboratório separado do Filer usa processos, sockets locais e ferramentas Linux. O runner Windows exclui esse laboratório. Não é necessário instalar clientes MariaDB ou Stalwart para a suite sintética.

## Instalação offline no Windows x64

Usa CPython 3.12 x64 e uma pasta local de wheels fora de todas as worktrees. O [lock SHA-256](../../requirements-win-amd64-cp312.lock) fixa os artefactos correspondentes a `requirements-dev.txt`. Os wheels são distribuídos separadamente do Git.

Numa máquina com acesso ao PyPI público e com Python 3.12 x64, cria a pasta externa e descarrega apenas os artefactos fixados no lock. O exemplo usa o Python da venv da máquina que prepara os wheels. Usa uma pasta temporária gravável nessa máquina.

```powershell
$wheelhouse = '<pasta-local-fora-das-worktrees>'
New-Item -ItemType Directory -Force -Path $wheelhouse | Out-Null
$env:PIP_CONFIG_FILE = 'NUL'
.\.venv\Scripts\python.exe -I -m pip --isolated --disable-pip-version-check --keyring-provider disabled download --no-input --no-cache-dir --only-binary=:all: --index-url https://pypi.org/simple --require-hashes --dest $wheelhouse -r requirements-win-amd64-cp312.lock
```

Em cada worktree de destino:

```powershell
.\dev\setup.ps1 -Wheelhouse $wheelhouse
.\dev\test.ps1
```

Se necessário, acrescenta `-Python` com o caminho para um CPython 3.12 x64 já instalado. O modo offline desativa o índice e a configuração do pip, bloqueia operações de rede no instalador Python e exige um wheel local com hash válido para cada versão. Revalida os artefactos mesmo numa venv já preenchida. Em caso de ficheiro em falta, hash diferente ou plataforma incompatível, corrige a wheelhouse antes de repetir. O modo offline não faz fallback para o PyPI. Para atualizar versões, coordena o novo conjunto de wheels e a revisão do lock com o integrador.

## Isolamento e resultados

O runner exige a venv local, cria uma pasta temporária nova sob essa venv, descarta variáveis herdadas de configuração e define `FLAREBO_LAB=1` com identidade e SQLite sintéticas. As fixtures do painel substituem as credenciais de teste antes de importar a aplicação. O runner bloqueia eventos Python de rede e execução externa antes da descoberta dos testes, restringe ligações SQLite a essa pasta ou a `:memory:` e bloqueia `ATTACH` e extensões SQLite. A descoberta abrange os `tests/test_*.py` com unittest. As migrações ensaiadas pela suite usam apenas fixtures.

Os controlos protegem o processo Python usado pela suite. Executa apenas código de teste revisto. Extensões nativas, acessos gerais ao sistema de ficheiros e processos fora do runner ficam fora dessas garantias. Usa um checkout sem dados ou credenciais reais. O runner é distinto da pré-visualização local `dev/run_local.py` e do laboratório Linux sob `tests/linux_integration/`.

O comando mostra a branch e o HEAD, e separa aprovados, falhas, ignorados e falhas esperadas. Falhas e erros produzem um código de saída diferente de zero. Uma worktree com alterações locais testa também essas alterações. Regista no [handoff](../agents/HANDOFF_TEMPLATE.md) o SHA, o estado Git, a versão Python, os comandos, as contagens e qualquer suite excluída ou bloqueada.

### Contrato de temporários SQLite

Usa `tempfile.TemporaryDirectory()` ou `tempfile.gettempdir()` no laboratório. O runner aponta ambos para a raiz temporária exclusiva da execução. Para bases em ficheiro, passa caminhos absolutos dentro dessa raiz. Os caminhos relativos, as URIs para ficheiros e `ATTACH` continuam bloqueados.

Para a memória partilhada do Ticker, o runner aceita apenas `file:ticker_lab_<32 dígitos hexadecimais minúsculos>?mode=memory&cache=shared` com `uri=True`. Os restantes formatos URI permanecem fora do contrato. A inspeção do Ticker encontrou também fixtures que passam explicitamente a pasta `tests/` como `dir` a `TemporaryDirectory`. Esses casos precisam de adotar a raiz temporária do runner numa revisão do agente Ticker. A G9.3 validou os padrões com sondas sintéticas. A suite Ticker completa fica por validar.

## Diagnóstico e atualização

- **Venv inexistente ou Python incompatível.** Confirma o executável 3.12 e executa a preparação na worktree certa. Preserva qualquer venv antiga antes de a substituir.
- **Erro ao criar SQLite ou temporários.** Confirma que a worktree e a sua venv são locais e graváveis. O runner usa a própria venv para temporários e não reutiliza caminhos de outras sessões.
- **Bloqueio de rede, subprocesso ou SQLite.** Revê o teste e a fixture. Preserva o bloqueio enquanto o teste depender de infraestrutura, comandos ou dados reais.
- **Atualização de dependências.** Coordena a revisão com o integrador. Muda apenas as versões necessárias, resolve e verifica numa venv nova, repete a suite e regista plataforma, versões e resultados antes de distribuir o novo SHA.
