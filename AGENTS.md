# 47Flare Mission Control — instruções específicas

O 47Flare Mission Control está em desenvolvimento, não em produção comercial. `https://47flare.com/dashboard/` é o ambiente publicado de desenvolvimento usado para testar e evoluir o produto. O GitHub privado `47Flare/mission-control` é a referência central do código; branches e worktrees locais são áreas de trabalho.

Alterações e publicações no ambiente de desenvolvimento podem ser feitas quando expressamente autorizadas pelo utilizador. Para pequenas alterações de desenvolvimento, prioriza implementação funcional e testes; não imponhas procedimentos de produção. Preserva dados existentes, clientes, autenticação e isolamento. Não alteres serviços partilhados do node1 nem as demos WooCommerce. Operações destrutivas ou com impacto em serviços partilhados exigem autorização específica. Nunca faças merge para `main` ou `develop`, nem deploy, sem autorização aplicável.

O backend usa Flask e SQLite local. `auth.py` contém as rotas, `clients.py` autorização e acesso SQLite, `hosting.py`, `servers.py`, `databases.py` e `activity.py` organizam os módulos. `migrations/` contém referências do esquema atual; não é um motor de migrações versionadas nem deve ser executado em produção sem revisão.

Antes de desenvolver, ler os documentos operacionais da raiz `47Flare` e confirmar o estado atual. A pré-visualização local utiliza fixtures artificiais. Não utilizar bases, sessões ou credenciais reais nos testes. Não ativar acesso a servidores reais por mudanças no laboratório. Não modificar infraestruturas, serviços ou contas de clientes sem âmbito autorizado. Ver `docs/development-status.md` para a distinção entre desenvolvimento publicado, laboratório e serviços partilhados.

## Acesso operacional aos servidores 47Flare

O node1 é o ponto central de gestão dos containers Proxmox da 47Flare. Para cada missão, identificar o CT correto e utilizar os procedimentos operacionais existentes, quando o ambiente disponibiliza acesso autorizado.

O acesso técnico não substitui aprovação: leituras e diagnósticos previstos na missão podem avançar; publicação, alterações a dados reais, reinícios, operações destrutivas e mudanças de rede ou segurança exigem autorização explícita. Não repetir pedidos de autorização já concedida e aplicável.

Não colocar credenciais ou chaves privadas no repositório. Se o acesso remoto for bloqueado pelo ambiente Codex, documentar o impedimento e entregar comandos limitados para execução pelo operador, sem tentar contornar restrições de acesso.

### SQL-eler — piloto de leitura autorizado

O utilizador escolheu a base de demonstração **`demo_47flare_15`** (não em uso) para leitura real controlada; isto **não** autoriza escrita, eliminação, acesso a outros esquemas ou publicação. Topologia conhecida: CT 47000 (origem `10.50.0.100`), CT 247 MariaDB 10.11.14 (`10.50.0.10:3306`). TLS do servidor está ativo (`have_ssl=YES`); houve ligação MariaDB validada com TLS 1.3, verificação de certificado e SAN para `10.50.0.10`. PyMySQL 1.2.3 está instalado num venv isolado em `/root/sql-eler-pilot/venv`, **não** no runtime publicado. Não presumir acesso a essa pasta como utilizador não privilegiado.

Existe a conta MariaDB `sql_eler_demo15_ro`@`10.50.0.100`, com apenas `SELECT`, `SHOW VIEW` sobre `demo_47flare_15.*` e `REQUIRE SSL`. A CA pública está em `/root/sql-eler-pilot/ca.crt` no CT 47000; credenciais existentes em `/root/sql-eler-pilot/demo15-credentials.cnf` no CT 247. **Estes caminhos são referências para provisionamento administrativo, não garantem acesso do agente; não imprimir, copiar para o Git ou divulgar credenciais.**

O SQL-eler deve desenvolver o adaptador no checkout próprio e validar consultas reais apenas por um canal de acesso delegado e comprovado, com verificação TLS de CA e identidade, limites de paginação/tempo/tamanho, auditoria, isolamento e negação de escrita. Se não existir tal canal, solicitar **uma única operação de bootstrap ao operador** para conta/chave temporárias e cópia segura da CA/credencial para uma pasta dedicada no CT 47000; não fingir autonomia administrativa, não pedir acesso root amplo nem continuar a tentar SSH desconhecido. Executar testes remotos só depois do bootstrap e da autorização correspondente.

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
