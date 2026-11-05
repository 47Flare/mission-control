# 47Flare Mission Control — instruções para agentes

- Comunica em português de Portugal. O painel Flask/SQLite tem autenticação Google, permissões por utilizador, PT/EN e temas claro/escuro. O código publicado pode não coincidir com `main` ou `develop`; verifica sempre as referências e o estado real antes de intervir.
- O GitHub privado `47Flare/mission-control` é a referência central do código. Faz fetch, escolhe a base adequada e cria uma branch e worktree por tarefa. Não edites worktrees de outros agentes, não uses force push e não faças merge para `main` ou `develop` sem autorização.
- Testa com SQLite e contas artificiais. O laboratório não é uma sandbox do sistema operativo: não usar credenciais ou serviços reais. Nunca colocar no Git segredos, tokens, dados pessoais, bases reais, logs ou backups.
- Preserva autorização no backend, isolamento por cliente, CSRF, sessões e auditoria. Email e SQL operacionais, ficheiros, backups a pedido e agentes permanecem bloqueados até autorização e validação.
- Produção exige autorização adequada, comparação com a versão instalada, recuperação e testes. A publicação de código no GitHub não é deploy. Não alterar infraestrutura ou trabalho paralelo fora do âmbito autorizado.
- Direção futura: um único dashboard com permissões individuais e recursos associados; o portal de cliente separado ainda existe. Priorizar unificação e funções locais antes de servidores externos.

## Desenvolvimento local

Depois de clonar o repositório privado, a partir do checkout principal:

```powershell
git fetch origin
git worktree add -b feature/minha-tarefa ../minha-tarefa origin/feature/mission-control
```

Escolhe outra base se o pedido o exigir. Na nova worktree, cria uma venv e instala `requirements-dev.txt`; define uma pasta temporária de laboratório e executa:

```powershell
New-Item -ItemType Directory -Force devdata | Out-Null
$env:TEMP=(Resolve-Path devdata).Path; $env:TMP=$env:TEMP
$env:FLAREBO_LAB='1'; $env:PYTHONPATH="$PWD;$PWD\tests"
python -m unittest discover -s tests -p 'test_*.py'
python dev/run_local.py
```

O servidor de laboratório usa dados artificiais e não deve ser exposto à rede. Revê diferenças, testa, verifica segredos e dados pessoais, faz commit e publica apenas a branch da tua tarefa. O `AGENTS.md` local não commitado noutras worktrees é trabalho a preservar.

