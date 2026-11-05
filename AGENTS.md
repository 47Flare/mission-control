# 47Flare Mission Control — instruções específicas

O 47Flare Mission Control está em desenvolvimento, não em produção comercial. `https://47flare.com/dashboard/` é o ambiente publicado de desenvolvimento usado para testar e evoluir o produto. O GitHub privado `47Flare/mission-control` é a referência central do código; branches e worktrees locais são áreas de trabalho.

Alterações e publicações no ambiente de desenvolvimento podem ser feitas quando expressamente autorizadas pelo utilizador. Para pequenas alterações de desenvolvimento, prioriza implementação funcional e testes; não imponhas procedimentos de produção. Preserva dados existentes, clientes, autenticação e isolamento. Não alteres serviços partilhados do node1 nem as demos WooCommerce. Operações destrutivas ou com impacto em serviços partilhados exigem autorização específica. Nunca faças merge para `main` ou `develop`, nem deploy, sem autorização aplicável.

O backend usa Flask e SQLite local. `auth.py` contém as rotas, `clients.py` autorização e acesso SQLite, `hosting.py`, `servers.py`, `databases.py` e `activity.py` organizam os módulos. `migrations/` contém referências do esquema atual; não é um motor de migrações versionadas nem deve ser executado em produção sem revisão.

Antes de desenvolver, ler os documentos operacionais da raiz `47Flare` e confirmar o estado atual. A pré-visualização local utiliza fixtures artificiais. Não utilizar bases, sessões ou credenciais reais nos testes. Não ativar acesso a servidores reais por mudanças no laboratório. Não modificar infraestruturas, serviços ou contas de clientes sem âmbito autorizado. Ver `docs/development-status.md` para a distinção entre desenvolvimento publicado, laboratório e serviços partilhados.

## Desenvolvimento

No PowerShell, a partir da raiz desta worktree:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
New-Item -ItemType Directory -Force devdata | Out-Null
$env:TEMP=(Resolve-Path devdata).Path
$env:TMP=$env:TEMP
$env:FLAREBO_LAB='1'
$env:PYTHONPATH="$PWD;$PWD\tests"
.\.venv\Scripts\python.exe -m unittest discover -s tests -p 'test_*.py'
.\.venv\Scripts\python.exe dev\run_local.py
```

Se `python` não estiver disponível no PATH, neste PC pode criar a venv com `& "C:\Users\Montas\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe" -m venv .venv`.

Abrir `http://127.0.0.1:18769/__fixture/admin` ou `/__fixture/client`. É um ambiente sintético sem autenticação real; não expor à rede. Os bloqueios de socket e subprocesso são guardas da aplicação de teste, não uma sandbox de segurança de sistema operativo. Nunca usar este runner para dados reais.

## Branches e colaboração

Criar uma branch e worktree exclusivas por tarefa paralela, a partir da referência adequada confirmada com `git fetch origin`. A base funcional habitual é `origin/feature/mission-control`; confirmar as instruções da tarefa antes de escolher outra base. Criar worktrees dentro de `C:\Users\Montas\Documents\47Flare\worktrees`:

```powershell
Set-Location C:\Users\Montas\Documents\47Flare\panel
git fetch origin
git worktree add -b feature/nome-da-tarefa ..\worktrees\nome-da-tarefa origin/feature/mission-control
```

Abrir a worktree no Codex, ler este ficheiro e os documentos comuns, desenvolver, testar com dados artificiais e rever diferenças. Publicar apenas a branch de tarefa quando expressamente autorizado. Não fazer merges para `main` ou `develop` sem autorização. Em conflito, não sobrescrever trabalho alheio: parar, ler as alterações de ambos e resolver por intenção; pedir contexto se necessário. Não apagar worktrees com alterações não guardadas.
