# Atlas — Administração inicial do Core

## Implementado nesta candidata

- `core/administration.py` acrescenta um esquema versionado na base SQLite standalone: contas, utilizadores pendentes, memberships, inventário de servidores, métodos de autenticação e auditoria.
- `core/administration_routes.py` fornece páginas e operações apenas para Superadmin autenticado, com autorização `admin:core`, validação CSRF e respostas sem cache.
- `templates/core_administration.html` oferece gestão de contas, utilizadores pendentes, memberships, servidores e auditoria no Dashboard, em português e inglês.
- A composição standalone anuncia cards Core, persiste ações rápidas por identidade estável e permite restaurar os atalhos iniciais. Os cards seguem o catálogo autorizado do backend.
- O esquema liga a identidade local já existente pelo mesmo `admin_id` e username, sem escrever na tabela de autenticação nem alterar o password hash.
- `python -m core.local_auth_admin rotate-password --database <instância>/standalone.sqlite3` permite ao Superadmin trocar a password numa TTY. Exige a password atual, não ecoa nenhuma password, mantém o ID/username, regista auditoria e invalida as sessões anteriores.
- O arranque HTTP exige o esquema preparado. A inicialização explícita da instância (`python -m core.standalone init --instance-root …`) aplica as tabelas aditivas.

Utilizadores são criados em estado `pending`, podem ficar sem email e não recebem passwords, tokens ou credenciais. O Superadmin pode preencher o registo da Patrícia no Dashboard. O inventário de servidores não abre ligações. A interface de permissões não apresenta controlos de atribuição até existirem identidades de cliente e operações que o serviço central possa efetivamente autorizar.

## Reutilização legacy

`clients.py` e as fases Seth de multiutilizador continuam a ser referência para memberships, permissões individuais e delegações. Não são importadas nesta candidata: assumem a base `clients.sqlite3`, sessões e handlers do Dashboard antigo. A adaptação usa IDs estáveis independentes de emails e tabelas `core_*` na base privada standalone.

## Limites funcionais atuais

- O registo de utilizadores fica pendente e não cria credenciais nem convites. A autenticação/seleção de contas de clientes ainda não existe.
- A secção Permissões é informativa; não permite atribuições. Atribuições só serão expostas quando forem aplicadas pelo serviço central às operações.
- O Plugin Manager standalone é de leitura. Plugins especializados continuam indisponíveis nesta composição.

## Trabalho ainda necessário

- Convites de uso único e autenticação de clientes, seleção de conta e revalidação do estado em cada operação. A implementação aguarda endpoint HTTPS para o standalone; o endpoint atual é HTTP e a rota `/dashboard/` publicada serve outra aplicação.
- Autorização central de permissões e respetivos âmbitos, delegações/expiração/revogação, agente técnico e permissões de plugin.
- Preferências de Dashboard persistidas por identidade em SQLite; ainda é necessário mover esta persistência quando o armazenamento principal mudar para MariaDB.
- Edição/transferência de associação de servidores, limites, catálogo de capacidades declaradas por plugins e apresentação avançada da auditoria.
- Login interativo e validação das rotas protegidas no navegador com a sessão Superadmin.

## Integração standalone

Registo de release e recuperação: [`deployments/atlas-1def33d-20261110.md`](deployments/atlas-1def33d-20261110.md). A release `1def33d` está ativa em `/opt/47flare-core-standalone/releases/atlas-1def33d/app`; a aplicação anterior continua preservada em `/opt/47flare-core-standalone/app`. A SQLite foi inicializada com tabelas aditivas e existe backup consistente privado, cujo hash está no registo. O Gunicorn usa `--no-control-socket` para não tentar criar o socket opcional em diretório root-owned. Validado por HTTP LAN e por reinício. A autenticação real com credencial Superadmin e as rotas protegidas requerem validação humana no navegador. A proposta para suportar a próxima jornada de cliente em HTTPS está em [`proposals/standalone-client-https.md`](proposals/standalone-client-https.md); não foram alterados serviços para a preparar.
