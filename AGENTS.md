# 47Flare Panel — instruções específicas

Este repositório é a referência local de desenvolvimento; não tem remote nem deploy automático. A base corresponde ao código observado em produção na Missão 6, com duas alterações de segurança locais documentadas no README: identidade administrativa parametrizada e bloqueio do serviço antigo em modo de laboratório. Não instalar diretamente este checkout em produção.

O backend usa Flask e SQLite local. `auth.py` contém as rotas, `clients.py` autorização e acesso SQLite, `hosting.py`, `servers.py`, `databases.py` e `activity.py` organizam os módulos. `migrations/` contém referências do esquema atual; não é um motor de migrações versionadas nem deve ser executado em produção sem revisão.

Antes de desenvolver, ler os documentos da raiz `47Flare` e confirmar o estado atual. A pré-visualização é **só local** e utiliza fixtures. Não utilizar a base, sessões ou credenciais reais nos testes. Não ativar acesso a servidores reais por mudanças no laboratório. Não modificar infraestruturas, serviços ou contas de clientes sem âmbito autorizado.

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

`main` é a referência da versão publicada, com as sanitizações declaradas; `develop` é integração. Criar uma branch por tarefa a partir de `develop` e uma worktree dentro de `C:\Users\Montas\Documents\47Flare\worktrees`:

```powershell
Set-Location C:\Users\Montas\Documents\47Flare\panel
git worktree add -b feature/nome-da-tarefa ..\worktrees\nome-da-tarefa develop
```

Abrir a worktree no Codex, ler este ficheiro e os documentos comuns, desenvolver, testar e rever diferenças. Integrar em `develop` apenas depois de testes e revisão; não fazer merges automáticos de código não testado. Atualizar `main` apenas após publicação autorizada e validada, preservando as sanitizações e documentando a correspondência com produção. Em conflito, não sobrescrever trabalho alheio: parar, ler as alterações de ambos e resolver por intenção; pedir contexto se necessário. Não apagar worktrees com alterações não guardadas.
