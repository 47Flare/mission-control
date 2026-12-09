# 47Flare Mission Control — instruções específicas

Para o estado operacional dos plugins e os comandos já verificados no DEV, consultar [Desenvolvimento e publicação de plugins](docs/AGENT_PLUGIN_DEVELOPMENT_AND_DEPLOY.md). O guia assinala explicitamente as operações ainda bloqueadas; uma wheel construída ou um commit local não demonstram publicação.

## Plugins Atlas — leitura obrigatória antes de desenvolver

Qualquer agente que crie ou adapte um plugin tem de começar por [`docs/core/PLUGIN_AGENT_START_HERE.md`](docs/core/PLUGIN_AGENT_START_HERE.md) e seguir [`docs/core/PLUGIN_CONTRACT_V1.md`](docs/core/PLUGIN_CONTRACT_V1.md) e [`docs/core/PLUGIN_SDK_V1.md`](docs/core/PLUGIN_SDK_V1.md), além das extensões aí referenciadas, incluindo [`docs/core/PLUGIN_ASSISTANT_ACTIONS_EXPERIMENTAL.md`](docs/core/PLUGIN_ASSISTANT_ACTIONS_EXPERIMENTAL.md) quando aplicável. Esta secção é um índice obrigatório; os detalhes técnicos permanecem nesses documentos.

- Antes de escrever código, regista no plano do trabalho a versão do Plugin Contract, Core API e extensões utilizadas. Confirma que a branch/commit de referência é compatível com o Core DEV alvo; não assumes que o branch de outro agente ou uma versão antiga do SDK está atualizado.
- Desenvolve o plugin numa branch/worktree própria, como pacote independente com manifesto e wheel instalável. Integra configurações, permissões, navegação e endpoints apenas pelos contratos aprovados; não alteres o Core, as suas rotas/templates/tabelas, nem o código de outros plugins para integrar o teu plugin.
- Para recursos partilhados, declara tipos/relações e usa `context.resources` conforme [`docs/core/PLUGIN_RESOURCE_DISCOVERY.md`](docs/core/PLUGIN_RESOURCE_DISCOVERY.md). Nunca leias diretamente a SQLite ou os dados internos de outro plugin.
- Para eventos notificáveis, consulta [`docs/core/NOTIFICATION_DISPATCHER_V1.md`](docs/core/NOTIFICATION_DISPATCHER_V1.md). `events` sem `notification_events` continua apenas publicação na outbox; para notificações, declara política tipada e usa o publisher de sessão ou o adaptador supervisionado descritos no contrato.
- A declaração tipada `assistant_actions` e a integração da Kiki são experimentais; não as apresentes como executor disponível. `email_templates` continua metadata declarativa. A entrega de email por notificações fica desligada até configuração explícita Superadmin; push continua futuro. Consulta `docs/core/PLUGIN_HOST_INFRASTRUCTURE_V1.md` e `docs/core/NOTIFICATION_DISPATCHER_V1.md` para distinguir capacidades publicadas, candidatas e futuras.
- Mantém lógica de negócio independente da interface Web, componentes responsivos e operações reutilizáveis pelo backend, preservando compatibilidade futura Android/iOS; não desenvolvas integração móvel nesta fase.
- Constrói e testa a wheel em ambiente isolado, incluindo autorização, CSRF quando aplicável, isolamento por conta, lifecycle e falha segura. Entrega branch/commit, versão do contrato, testes e limitações.
- Se faltar uma capacidade genérica do Core/SDK, documenta uma reprodução mínima e comunica-a ao Atlas com a versão dos contratos e a fronteira de segurança afetada. Mantém essa integração opcional e falha fechadamente; não cries uma exceção no Core.

### Referência de contratos

O ponto de entrada atualizado para o repositório, release DEV, versões instaladas, base de plugin, capabilities e onboarding é [`docs/DEVELOPMENT_HOME.md`](docs/DEVELOPMENT_HOME.md). O snapshot verificado em 2026-12-09 aponta para `origin/integration/patricia-core-dev-release` em `e709a518679ce59ce8435266862d13b469a15a15`; `feature/atlas-resource-registry` é uma referência histórica e não a base atual. O contrato base é Plugin Contract v1.0 / Core API 1.1.0. Continua obrigatório ler [`docs/core/PLUGIN_AGENT_START_HERE.md`](docs/core/PLUGIN_AGENT_START_HERE.md) e os contratos específicos antes de desenvolver.

As ações tipadas para assistentes continuam experimentais; email/templates e eventos continuam declarações sem serviços comuns operacionais. Capacidades futuras ou experimentais não devem ser descritas como estáveis.

As instruções desta raiz aplicam-se às pastas de plugins existentes. Não é necessário criar `AGENTS.md` repetidos dentro de cada diretório de plugin; consulte os documentos técnicos ligados acima.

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

Criar uma branch e worktree exclusivas por tarefa, a partir da referência adequada confirmada com `git fetch origin`. Para novos plugins, a base verificada está em [`docs/DEVELOPMENT_HOME.md`](docs/DEVELOPMENT_HOME.md); para alterações de Core, confirmar a referência indicada pela missão e a release DEV atual antes de escolher base. Criar worktrees dentro de `C:\Users\Montas\Documents\47Flare\worktrees`:

```powershell
Set-Location C:\Users\Montas\Documents\47Flare\panel
git fetch origin
git worktree add -b feature/nome-da-tarefa ..\worktrees\nome-da-tarefa origin/feature/mission-control
```

Abrir a worktree no Codex, ler este ficheiro e os documentos comuns, desenvolver, testar com dados artificiais e rever diferenças. Publicar apenas a branch de tarefa quando expressamente autorizado. Não fazer merges para `main` ou `develop` sem autorização. Em conflito, não sobrescrever trabalho alheio: parar, ler as alterações de ambos e resolver por intenção; pedir contexto se necessário. Não apagar worktrees com alterações não guardadas.
