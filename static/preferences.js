(function () {
  // Close the open dock panel before an outside click or touch reaches other handlers.
  function closeOutside(event) {
    const path = typeof event.composedPath === 'function' ? event.composedPath() : [];
    document.querySelectorAll('.dock details[open]').forEach(function (menu) {
      const inside = path.length ? path.includes(menu) : menu.contains(event.target);
      if (!inside) menu.open = false;
    });
  }
  document.addEventListener('pointerdown', closeOutside, true);
  document.addEventListener('click', closeOutside, true);
})();
(function () {
  const translations = {
    'Pesquisar ferramentas · Ctrl+K':'Search tools · Ctrl+K','Menu e Pesquisa':'Menu and Search',
    'Gestor SQL':'SQL Manager','Administração SQL':'SQL Administration','Visão geral':'Overview',
    'Servidor autorizado':'Authorized server','Selecionar servidor':'Select server','Servidor':'Server',
    'Bases de dados':'Databases','Utilizadores SQL':'SQL users','Armazenamento medido':'Measured storage',
    'Indisponível':'Unavailable','Informativo; sem limite imposto':'Informational; no limit enforced',
    'Utilização medida e associação ao servidor SQL.':'Measured usage and SQL server assignment.',
    'Criar base':'Create database','Ainda não existem bases de dados neste serviço.':'No databases exist in this service yet.',
    'Utilizador SQL':'SQL user','Operações':'Operations','As passwords geradas são mostradas apenas nesta sessão.':'Generated passwords are shown only in this session.',
    'Nome do utilizador':'Username','Password (opcional)':'Password (optional)','Gerar automaticamente':'Generate automatically',
    'Criar utilizador':'Create user','Nova password':'New password','Eliminar':'Delete','Privilégios por base':'Privileges per database',
    'Permissões permitidas: SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, INDEX, DROP, REFERENCES, SHOW VIEW e TRIGGER.':'Allowed privileges: SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, INDEX, DROP, REFERENCES, SHOW VIEW and TRIGGER.',
    'Utilizador':'User','Base de dados':'Database','Privilégios':'Privileges','Consultar':'View','Aplicar seleção':'Apply selection',
    'Revogar tudo':'Revoke all','Ainda não existem utilizadores SQL.':'No SQL users exist yet.',
    'O acesso é validado pelo Atlas em cada pedido. O armazenamento é uma medição, não uma quota imposta.':'Atlas validates access on every request. Storage is measured; no quota is enforced.',
    'Visão geral':'Overview','phpMyAdmin · Leitura':'phpMyAdmin · Read-only','phpMyAdmin · Escrita autorizada':'phpMyAdmin · Authorized write',
    'Abrir phpMyAdmin':'Open phpMyAdmin','Administração':'Administration','Voltar ao SQL Manager':'Back to SQL Manager',
    'Configuração fornecida pelo host':'Host-provided configuration','Configuração de ligações':'Connection configuration',
    'Diagnóstico de ligação':'Connection diagnostics','Executa uma consulta de saúde usando a porta aprovada pelo host. Os segredos não são apresentados.':'Runs a health query using the host-approved port. Secrets are not shown.',
    'Testar ligação TLS e SQL':'Test TLS and SQL connection','Endpoints, credenciais, fingerprint SSH e CA TLS são fornecidos pela configuração privada do host através de':'Endpoints, credentials, SSH fingerprint and TLS CA are provided by the host private configuration through',
    'Abrir configuração do plugin':'Open plugin configuration','O Servers Manager publica referências account-scoped sem endpoint nem credenciais; não é consultado diretamente. O host pode resolver vários':'Servers Manager publishes account-scoped references without endpoints or credentials; it is not queried directly. The host can resolve multiple',
    'Servidor configurado':'Configured server','Quota de bases por conta':'Database quota per account','Quota de utilizadores por conta':'SQL user quota per account',
    'Não configurada':'Not configured','Servidor SQL':'SQL server','Escolha um cliente para consultar as bases associadas ao serviço SQL Manager.':'Choose a client to view databases associated with SQL Manager.',
    'Selecionar cliente':'Select client','Cliente ativo':'Active client','Não foi possível concluir a seleção do cliente.':'Could not complete client selection.',
    'Privilégios atualizados.':'Privileges updated.','Base de dados eliminada e removida do registo.':'Database deleted and removed from the registry.',
    'Escreva exatamente':'Type exactly','para confirmar:':'to confirm:','Confirmar eliminação':'Confirm deletion','Cancelar':'Cancel',
    'A verificar…':'Checking…','Ligação OK':'Connection OK','Falha de ligação:':'Connection failed:',
    'A base de dados':'The database','será eliminada permanentemente.':'will be permanently deleted.',
    'O utilizador SQL':'The SQL user','será eliminado permanentemente.':'will be permanently deleted.',
    'Gerar nova password para':'Generate a new password for','Privilégios atuais:':'Current privileges:',
    'Acessos revogados.':'Access revoked.',
    'Utilizador criado.':'User created.','Utilizador criado. Password apresentada agora, guarde-a:':'User created. Password shown now; save it:',
    'Nova password de':'New password for','; guarde-a agora:':'; save it now:',
    'Ligação SSH ao sharedhost:':'SSH connection to shared host:','Porta MariaDB:':'MariaDB port:','Ligação SSH ao servidor de email:':'SSH connection to mail server:','Estado operacional':'Operational status','Monitorização indisponível':'Monitoring unavailable','Sem dados recentes dos domínios.':'No recent domain data.','Falhas confirmadas nos domínios':'Confirmed domain failures','Domínios a verificar':'Domains needing attention','Domínios verificados sem falhas':'Monitored domains have no failures','Resultado da monitorização existente.':'Result of existing monitoring.','Estado do serviço desconhecido':'Service status unknown','Estado desconhecido':'Status unknown','Sem monitorização de backups integrada.':'No integrated backup monitoring.','Sem verificação de saúde DNS integrada.':'No integrated DNS health check.',

    'Ver perfil →':'View profile →','Dados inválidos':'Invalid details','Não foi possível guardar a configuração. Verifica o subdomínio, os aliases e o endereço de redirecionamento.':'The settings could not be saved. Check the subdomain, aliases and redirect address.','Voltar aos domínios':'Back to domains',
    'Criar base de dados':'Create database','Inventário de email; recolha não integrada.':'Email inventory; collection is not integrated.',
    'Espaço usado observado:':'Observed used space:','Quota pretendida no painel:':'Desired panel quota:','Limite de inodes pretendido no painel:':'Desired panel inode limit:','Sem valor no painel':'No panel value','Operações SQL desativadas.':'SQL operations disabled.',
    'Sem perfil pretendido':'No desired profile','Não há alojamentos no inventário.':'There are no hosting accounts in the inventory.','Limites e extensões observados: desconhecidos.':'Observed limits and extensions: unknown.','Valores iniciais sugeridos; ainda não existe perfil guardado.':'Suggested initial values; no profile has been saved yet.','Versão':'Version','Estado:':'Status:','Limite de inodes':'Inode limit','Subdomínio':'Subdomain','Aliases (separados por vírgula)':'Aliases (comma-separated)','Redirecionamento HTTPS':'HTTPS redirect','Forçar HTTPS (pedido de painel)':'Force HTTPS (panel request)','Apenas observar':'Observe only',
    'Perfil pretendido no painel':'Desired panel profile','Este perfil não foi confirmado no servidor.':'This profile has not been confirmed on the server.','Não existe perfil pretendido visível.':'No desired profile is visible.','Perfil pretendido pendente':'Desired profile pending','Versão observada:':'Observed version:','Versão pretendida:':'Desired version:','Desconhecido':'Unknown','PHP-FPM:':'PHP-FPM:',
    'Explorar ferramentas →':'Explore tools →','PHP Manager':'PHP Manager','Recursos':'Resources','Domínios':'Domains','← PHP Manager':'← PHP Manager','← Área de cliente':'← Client area','← Visão geral':'← Overview',
    'Perfis PHP-FPM configurados no painel. A aplicação ao servidor ainda não está integrada.':'PHP-FPM profiles configured in the panel. Applying them to the server is not integrated yet.','Perfil de painel pendente de integração com o servidor. Última recolha:':'Panel profile pending server integration. Last collected:','Estado observado':'Observed status','Versão no inventário:':'Inventory version:','Perfil PHP-FPM no painel':'Panel PHP-FPM profile','Limite de memória (MiB)':'Memory limit (MiB)','Tempo máximo (s)':'Maximum time (s)','Upload máximo (MiB)':'Maximum upload (MiB)','Extensões':'Extensions','Guardar perfil de painel':'Save panel profile','Consulta os perfis PHP dos teus alojamentos. A gestão permanece com a equipa 47Flare.':'View PHP profiles for your hosting. Management remains with the 47Flare team.','Perfil informado pelo painel. Não é uma confirmação de aplicação no servidor.':'Profile reported by the panel. It does not confirm server application.','Versão configurada:':'Configured version:','Estado observado:':'Observed status:','Limites':'Limits','Memória:':'Memory:','Tempo máximo:':'Maximum time:','Upload máximo:':'Maximum upload:',
    'Utilização lida do inventário e limites registados no painel. Os limites não são aplicados ao servidor.':'Usage read from inventory and limits recorded in the panel. Limits are not applied to the server.','Espaço usado:':'Used space:','Quota:':'Quota:','Não configurada':'Not configured','Limite de inodes:':'Inode limit:','Quota de disco (GiB)':'Disk quota (GiB)','Guardar limites de painel':'Save panel limits','Configurações de painel pendentes de integração; não alteram DNS, Nginx nem certificados.':'Panel settings pending integration; they do not change DNS, Nginx or certificates.','Configurações informativas dos teus alojamentos; alterações são geridas pela equipa 47Flare.':'Informational settings for your hosting; changes are managed by the 47Flare team.','Aliases observados:':'Observed aliases:','Redirecionamento pedido:':'Requested redirect:','Subdomínio pedido:':'Requested subdomain:','Aliases pedidos:':'Requested aliases:','Guardar configuração de painel':'Save panel configuration','Observar certificado':'Observe certificate','Pedir forçar HTTPS':'Request HTTPS enforcement',
    'Inventário de laboratório; dados sintéticos.':'Laboratory inventory; synthetic data.','Operações desativadas até existir confirmação e reconciliação do fornecedor.':'Operations are disabled until provider confirmation and reconciliation are available.','Os estados existentes não foram confirmados pelo fornecedor.':'Existing states have not been confirmed by the provider.','Estado observado: desconhecido':'Observed state: unknown','Estado observado: desconhecido →':'Observed state: unknown →','Última confirmação: não disponível':'Last confirmation: unavailable','Auditoria administrativa':'Administrative audit','Sem operações registadas.':'No operations recorded.','Não há contas neste domínio.':'There are no accounts in this domain.',
    'Gestão SQL':'SQL management','As operações de administração SQL não estão disponíveis na infraestrutura real.':'SQL administration operations are unavailable on the real infrastructure.',
    'Bases de dados →':'Databases →','Consultar bases de dados →':'View databases →','Gestão de ficheiros e backups em preparação.':'File and backup management is in preparation.',
  'O estado refere-se ao inventário, não confirma a ligação à base de dados.':'The status describes the inventory and does not confirm database connectivity.',
  'Configurações pretendidas no painel; não estão confirmadas nem aplicadas nos servidores.':'Desired settings in the panel; they have not been confirmed or applied on the servers.',
  'Origem de inventário':'Inventory source','Origens de inventário':'Inventory sources','Recolha ainda não configurada.':'Collection is not configured yet.','Atualizar inventário':'Refresh inventory','← Bases de dados':'← Databases','Informação':'Information','Alojamentos associados':'Associated hosting','Associar alojamento':'Associate hosting','Inventário indisponível.':'Inventory unavailable.','Associar sem visibilidade':'Associate as hidden','Associar e tornar visível':'Associate and make visible','Uma base partilhada por clientes diferentes ou com proprietário desconhecido não é apresentada no portal.':'A database shared between different customers or with an unknown owner is not shown in the portal.','Visível':'Visible','Oculto':'Hidden','Ocultar':'Hide','Mostrar':'Show','Remover associação':'Remove association','Servidor associado':'Associated server','Motor e versão':'Engine and version','Espaço utilizado':'Used space','Não identificados':'Unidentified','Não identificado':'Unidentified',
  'Bases de dados':'Databases','Inventário de metadados. A gestão de bases e credenciais ainda não está disponível.':'Metadata inventory. Database and credential management is not yet available.','Pesquisar':'Search','Servidor':'Server','Estado':'Status','Disponível':'Available','Indisponível':'Unavailable','Desatualizado':'Outdated','Não integrado':'Not integrated','Alojamento por identificar':'Hosting unidentified','Proprietário desconhecido':'Owner unknown','Sem alojamento associado':'No hosting linked','Não há bases de dados para apresentar.':'No databases to display.','Não há bases de dados disponíveis.':'No databases available.','Consulta as bases atribuídas aos teus alojamentos. A gestão de credenciais ainda não está disponível.':'View databases assigned to your hosting. Credential management is not yet available.','Inventário de alojamentos indisponível.':'Hosting inventory unavailable.',
    'Gestor de email':'Email manager','Inventário de laboratório. As operações só usam o adaptador simulado configurado localmente.':'Laboratory inventory. Operations use only the locally configured simulated adapter.','Adaptador Stalwart não configurado: nenhuma alteração é enviada a serviços reais.':'Stalwart adapter is not configured: no changes are sent to real services.','Associação':'Assignment','Com cliente':'Assigned','Sem cliente':'Unassigned','Adicionar domínio sintético':'Add synthetic domain','Domínio':'Domain','Cliente':'Customer','Quota (bytes)':'Quota (bytes)','Preparar criação':'Prepare creation','Sem cliente associado':'No customer assigned','contas':'accounts','Ativo':'Active','Suspenso':'Suspended','Atualizado':'Up to date','Não há domínios de email para apresentar.':'No email domains to display.','← Email':'← Email','Dados desatualizados: confirmar no futuro adaptador antes de operar.':'Data is outdated: confirm with the future adapter before operating.','Preparar conta':'Prepare account','Nome local':'Local name','Preparar suspensão':'Prepare suspension','Preparar eliminação':'Prepare deletion','Alias / origem':'Alias / source','Destino':'Destination','Tipo':'Type','Encaminhamento':'Forwarder','Adicionar':'Add','Consulta dos domínios e contas atribuídos à tua organização.':'View domains and accounts assigned to your organization.','Não tens domínios de email atribuídos.':'You have no assigned email domains.','Não tens contas de email atribuídas.':'You have no assigned email accounts.',

    'Domínios e monitorização':'Domains and monitoring','Atividade registada':'Recorded activity','Histórico de incidentes':'Incident history',
    'Permissões individuais':'Individual permissions','Aplicam-se além das associações de recursos. Gerir inclui Ver. O acesso global do Superadmin é separado e não pode ser alterado aqui.':'They apply in addition to resource assignments. Manage includes View. Superadmin global access is separate and cannot be changed here.','Ver':'View','Gerir':'Manage','Permissões alteradas':'Permissions changed','Permissões':'Permissions',
    'Utilizadores associados':'Associated users','Um utilizador pode aceder a várias contas. Cada associação e respetivas permissões são independentes.':'A user can access multiple accounts. Each membership and its permissions are independent.','Associação ativa':'Active membership','Guardar permissões':'Save permissions','Acesso delegado também exige uma delegação ativa com o mesmo âmbito.':'Delegated access also requires an active delegation with the same scope.','Revogar associação':'Revoke membership','Associação revogada; as permissões foram preservadas e estão inativas.':'Membership revoked; permissions were preserved and are inactive.','Reativar associação':'Reactivate membership','Utilizador registado':'Registered user','Utilizador registado ou convite pendente':'Registered user or pending invitation','Selecionar utilizador':'Select user','A nova associação começa sem permissões de módulo.':'The new membership starts without module permissions.','Associar utilizador':'Add user','Email Google a associar':'Google email to associate','Convidar e associar':'Invite and associate','Convite pendente; o acesso só fica ativo depois do primeiro login Google verificado.':'Invitation pending; access becomes active only after the first verified Google login.','Cria uma associação pendente. O utilizador confirma a identidade ao iniciar sessão com este email Google; não é enviado email automaticamente nem são atribuídas permissões.':'Creates a pending membership. The user confirms this identity by signing in with this Google email; no email is sent automatically and no permissions are granted.','Acesso delegado':'Delegated access','Uma delegação direta dá à conta escolhida acesso limitado aos recursos desta conta. O utilizador também precisa de associação e permissão no lado da conta delegada. Delegações não se propagam a terceiros.':'A direct delegation gives the selected account limited access to this account’s resources. The user also needs membership and permission on the delegate account. Delegations do not pass through to third parties.','Guardar âmbito delegado':'Save delegated scope','Para revogar, desmarca todas as permissões e guarda.':'To revoke, clear all permissions and save.','Conta que recebe acesso':'Account receiving access','Selecionar conta':'Select account','Escolhe apenas os módulos e operações necessários.':'Choose only the required modules and operations.','Guardar delegação':'Save delegation','Mudar de conta':'Switch account','Selecionar conta':'Select account','Escolhe a conta e o contexto de acesso para esta sessão.':'Choose the account and access context for this session.','Delegada à conta':'Delegated to account','Acesso através de':'Access through','Conta associada diretamente':'Directly associated account','Abrir conta':'Open account',
    '← Visão geral':'← Overview','Consulta as associações de alojamentos e as alterações a servidores já registadas no painel.':'Review hosting assignments and server changes already recorded in the panel.',
    'Os restantes módulos ainda não têm um registo de auditoria completo.':'Other modules do not yet have a complete audit trail.','Tipo de atividade':'Activity type','Toda a atividade':'All activity',
    'Atribuição de alojamento':'Hosting assignment','Atribuição removida':'Assignment removed','Alteração registada':'Change recorded','Utilizador associado':'User added','Associação reativada':'Membership restored','Associação revogada':'Membership revoked','Convite criado':'Invitation created','Identidade Google ativada':'Google identity activated','Delegação atualizada':'Delegation updated','Alteração de acesso':'Access change','Delegação para':'Delegation to','Responsável':'Actor','Não existem registos para este filtro.':'No activity matches this filter.',
    'Gestão do painel':'Panel management','Acede às áreas disponíveis.':'Open the available areas.','Clientes e permissões':'Clients and permissions','Gerir contas e atribuir domínios e serviços visíveis.':'Manage accounts and assign domains and visible services.','Gerir clientes →':'Manage clients →',
    'Alojamentos e servidores':'Hosting and servers','Consultar o inventário e as associações existentes.':'Review the inventory and existing assignments.','Alojamentos →':'Hosting →','Servidores →':'Servers →',
    'Acompanhar o estado dos sites e os incidentes.':'Monitor website status and incidents.','Domínios e alertas →':'Domains and alerts →','Consultar as alterações de alojamentos e servidores registadas.':'Review recorded hosting and server changes.','Atividade registada →':'Recorded activity →',
    'Em preparação':'In preparation','DNS, bases de dados, PHP, email, ficheiros e backups ainda não podem ser geridos neste painel.':'DNS, databases, PHP, email, files and backups cannot yet be managed in this panel.',
    'Pesquisar domínio':'Search domain','Tipo':'Type','Todos':'All','Sites configurados':'Configured sites','Demonstrações':'Demos','Atribuição':'Assignment','Todas':'All','Com cliente':'Assigned','Sem cliente':'Unassigned','Limpar filtros':'Clear filters','Alojamentos encontrados':'Hosting accounts found','Não existem alojamentos para estes filtros.':'No hosting accounts match these filters.',
    'Servidor não associado.':'No server assigned.','Identificada na configuração — por verificar':'Identified in configuration — unverified','O estado dos serviços não substitui a monitorização pública do domínio.':'Service status does not replace public domain monitoring.',
    'Servidor:':'Server:','Limite de espaço não disponível.':'Storage limit unavailable.','Bases de dados e email':'Databases and email','Os detalhes e a gestão destes serviços ainda não estão disponíveis no painel.':'Details and management for these services are not yet available in the panel.',
    'Ver domínios →':'View domains →','Ver servidores →':'View servers →','Os serviços indicados são os associados à tua conta; a respetiva gestão pode ainda não estar disponível no painel.':'The services shown are assigned to your account; their management may not yet be available in the panel.','Inventário disponível':'Inventory available',
    'Inventário — por verificar':'Inventory — unverified','Associação manual':'Manual association','Importado do inventário':'Imported from inventory','Alojamento importado':'Hosting imported','Sincronizar inventário':'Synchronize inventory',
    "Servidores":"Servers","Servidor":"Server","Local":"Local","Externo":"External","Não integrado":"Not integrated","Ligado":"Connected","Servidores registados e estado da integração com o painel.":"Registered servers and their connection to the panel.","Registar servidor":"Register server","A integração é configurada separadamente. Não introduzas credenciais neste formulário.":"Integration is configured separately. Do not enter credentials in this form.","Nome":"Name","Tipo":"Type","Serviços disponíveis":"Available services","← Servidores":"← Servers","Dados do servidor":"Server details","Guardar alterações":"Save changes","Domínios associados":"Associated domains","Remover associação":"Remove association","Sem domínios associados.":"No associated domains.","Domínio monitorizado ou atribuído":"Monitored or assigned domain","Associar domínio":"Associate domain","Servidor ainda não integrado. Os alojamentos não podem ser consultados.":"Server not integrated yet. Hosting cannot be viewed.","Servidor registado":"Server registered","Servidor atualizado":"Server updated","Domínio associado":"Domain associated","Associação removida":"Association removed","Servidores associados aos teus serviços.":"Servers associated with your services.","Não existem servidores associados à tua conta.":"No servers are associated with your account.","← Alojamento":"← Hosting","Em preparação":"In preparation","A consulta e o download de backups ainda não estão disponíveis neste painel.":"Backup browsing and downloads are not yet available in this panel.","Ver backups →":"View backups →","Backups":"Backups",
    'Domínios e alertas':'Domains and alerts',
    'Monitorização indisponível':'Monitoring unavailable',
    'Não foi possível obter dados recentes.':'Recent data could not be retrieved.',
    'Domínios com falhas':'Domains with failures','Também existem domínios a verificar.':'Some domains also need review.',
    'Domínios a verificar':'Domains needing review','Tudo ok':'Everything is OK',
    'Todos os domínios verificados responderam.':'All checked domains responded.',
    'Ver domínios e alertas →':'View domains and alerts →',
    '← Voltar ao Mission Control':'← Back to dashboard',
    'As verificações são feitas pela VPS mx. Os sites locais têm uma tolerância de cinco minutos. Os alertas são enviados apenas quando ativos para o domínio.':'Checks run from the mx VPS. Local sites have a five-minute grace period. Alerts are sent only when enabled for the domain.',
    'A monitorização está indisponível ou os resultados estão desatualizados. Tenta novamente dentro de instantes.':'Monitoring is unavailable or results are out of date. Please try again shortly.',
    'Sites alojados no servidor':'Sites hosted on the server','Sites externos':'External sites',
    'A aguardar':'Waiting','A aguardar confirmação':'Waiting for confirmation','Online':'Online','Verificar':'Review','Falha':'Failed','Alertas ativos':'Alerts on','Alertas desligados':'Alerts off',
    'Por atribuir':'Unassigned',
    'Histórico de incidentes':'Incident history','Ver detalhes':'View details',
    'Detalhes do incidente':'Incident details',
    'Primeira falha observada:':'First observed failure:','Confirmado:':'Confirmed:',
    'Recuperado:':'Recovered:','Duração observada:':'Observed duration:',
    'Detalhe técnico:':'Technical detail:','Não disponível':'Unavailable','← Domínios e alertas':'← Domains and alerts',
    'TESTE · Simulação visual. Não representa um incidente real.':'TEST · Visual simulation. This is not a real incident.',
    'OFFLINE':'OFFLINE','RECUPERADO':'RECOVERED','TESTE':'TEST',
    'Só admin':'Admin only','Admin e cliente':'Admin and client',"Área de cliente":"Client area","Clientes":"Clients","Cria e gere as contas dos teus clientes.":"Create and manage your client accounts.","Novo cliente":"New client","Nome ou empresa":"Name or company","Email Google":"Google email","Criar cliente":"Create client","Contas":"Accounts","Ativo":"Active","Desativado":"Disabled","domínios":"domains","Ainda não existem clientes registados.":"No clients registered yet.","← Clientes":"← Clients","Dados do cliente":"Client details","Estado":"Status","Guardar alterações":"Save changes","Desativar a conta impede o acesso nas sessões existentes.":"Disabling the account revokes access to existing sessions.","Domínios e serviços visíveis":"Visible domains and services","Seleciona apenas serviços efetivamente contratados para este domínio.":"Select only services actually contracted for this domain.","Alojado no servidor":"Hosted on the server","Externo":"External","Guardar serviços":"Save services","Desassociar domínio":"Unassign domain","Sem domínios associados.":"No domains assigned.","Associar domínio existente":"Assign existing domain","A lista de domínios está temporariamente indisponível.":"The domain list is temporarily unavailable.","Domínio":"Domain","Serviços visíveis para o cliente":"Services visible to the client","Associar domínio":"Assign domain","Não há domínios disponíveis para associar.":"No domains available to assign.","Olá":"Hello","Os teus domínios e serviços.":"Your domains and services.","Estado temporariamente indisponível.":"Status temporarily unavailable.","A aguardar confirmação":"Awaiting confirmation","A verificar":"Under review","Estado indisponível":"Status unavailable","Não tens domínios associados.":"No domains assigned to you.","Incidentes":"Incidents","← Área de cliente":"← Client area","Incidente":"Incident","Não foi possível guardar":"Could not save","Já existe um cliente com este email.":"A client with this email already exists.","Este domínio já está associado a um cliente.":"This domain is already assigned to a client.","Voltar aos clientes":"Back to clients","Início":"Home","Manutenção":"Maintenance","Alojamento":"Hosting",'Associar outro domínio existente':'Assign another existing domain',
'Regista uma associação no Mission Control. Esta ação não altera DNS, alojamento ou monitorização.':'Records an association in the dashboard. This does not change DNS, hosting or monitoring.',
'Localização':'Location','Este domínio ainda não está registado na monitorização.':'This domain has not yet been added to monitoring.',"Sem cliente associado":"No client assigned","Última verificação":"Last checked","Associar a cliente":"Assign to client","Selecionar cliente":"Select client","Associar":"Assign","Incidentes recentes":"Recent incidents","Histórico temporariamente indisponível.":"Incident history is temporarily unavailable.","Sem incidentes recentes.":"No recent incidents.","Ver histórico completo →":"View full history →","Consulta as ocorrências dos teus domínios com monitorização visível.":"View incidents for your domains with monitoring enabled.","Todos os domínios":"All domains","Todos os estados":"All statuses","De":"From","Até":"To","Aplicar filtros":"Apply filters","Página":"Page","← Anterior":"← Previous","Seguinte →":"Next →","Não existem incidentes para estes filtros.":"No incidents match these filters.","Alojamentos":"Hosting","Inventário de leitura do Sharedhost. Os dados são atualizados periodicamente.":"Read-only Sharedhost inventory. Data is refreshed periodically.","Inventário indisponível":"Inventory unavailable","Não foi possível obter dados recentes do Sharedhost.":"Could not retrieve recent Sharedhost data.","Última recolha":"Last collected","Demonstração":"Demo","Site configurado":"Configured site","Associação manual":"Manual assignment","Serviço ativo":"Service active","Verificar serviço":"Check service","Não foram encontrados alojamentos.":"No hosting accounts found.","← Alojamentos":"← Hosting","Dados do alojamento":"Hosting details","Domínio:":"Domain:","Utilizador do sistema:":"System user:","Diretório web:":"Web root:","Não identificado":"Not identified","Base de dados:":"Database:","Não identificada":"Not identified","Espaço ocupado:":"Disk usage:","Indisponível":"Unavailable","Não configurado":"Not configured","Cliente associado":"Assigned client","Associação manual — por verificar":"Manual assignment — unverified","Cliente desativado":"Client disabled","Guardar associação":"Save assignment","Atividade administrativa":"Administrative activity","Associação alterada":"Assignment changed","Associação removida":"Assignment removed","Sem alterações registadas.":"No changes recorded.","Os alojamentos atribuídos à tua conta.":"Hosting assigned to your account.","O inventário está temporariamente indisponível.":"The inventory is temporarily unavailable.","Não tens alojamentos atribuídos.":"No hosting has been assigned to you.","Informação":"Information","Estado do serviço web:":"Web service status:","Serviços disponíveis":"Available services","Serviço web":"Web service","Ver alojamentos →":"View hosting →",'Cliente':'Client','Cliente desativado':'Client disabled','Administração':'Administration','O teu centro de operações':'Your operations centre',
    'Visão geral':'Overview','Bem-vindo':'Welcome','ao Mission Control.':'to Mission Control.',
    'O lugar para acompanhar os serviços e organizar a operação dos teus projetos.':'Your place to monitor services and manage your projects.',
    'Infraestrutura':'Infrastructure','Ligações aos serviços':'Service connections',
    'Verificadas ao abrir esta página':'Checked when you open this page',
    'Alojamento partilhado':'Shared hosting','Ligação SSH ao sharedhost':'SSH connection to shared host',
    'Base de dados':'Database','Porta MariaDB':'MariaDB port',
    'Servidor de email':'Mail server','Ligação SSH ao servidor de email':'SSH connection to mail server',
    'Porta acessível':'Port reachable','Sem resposta':'No response',
    'Estas verificações confirmam a ligação às portas indicadas.':'These checks confirm connectivity to the indicated ports.',
    'Centro de ferramentas':'Tool centre','O que vamos gerir aqui.':'Manage your operations.',
    'As ferramentas abaixo estão em desenvolvimento.':'The tools below are under development.',
    'Clientes e alojamento':'Clients and hosting','Organizar contas e projetos dos teus clientes.':'Organise your clients and their projects.',
    'Clientes':'Clients','Alojamentos':'Hosting','Lojas':'Stores','Em desenvolvimento':'In development',
    'Domínios e certificados':'Domains and certificates','Preparar os domínios e acompanhar a configuração.':'Set up domains and manage their configuration.',
    'Domínios':'Domains','Certificados':'Certificates','Redirecionamentos':'Redirects',
    'Ficheiros e bases de dados':'Files and databases','Gerir recursos e cópias de segurança dos projetos.':'Manage project resources and backups.',
    'Ficheiros':'Files','Bases de dados':'Databases','Email':'Email',
    'Contas e serviços de email dos clientes.':'Client email accounts and services.','Contas':'Accounts','Encaminhamentos':'Forwarders',
    'Monitorização':'Monitoring','Acompanhar disponibilidade, incidentes e alertas.':'Track availability, incidents and alerts.',
    'Estado dos sites':'Website status','Alertas':'Alerts','Histórico':'History',
    'Segurança e atividade':'Security and activity','Controlar acessos e consultar operações.':'Manage access and review operations.',
    'Acessos':'Access','Atividade':'Activity','Proteções':'Protections','Segurança':'Security',
    'Visitar o site':'Visit website','Terminar sessão':'Sign out','Claro':'Light','Escuro':'Dark','Automático':'Automatic',
    'Tickets de suporte':'Support tickets','Fila global de pedidos de suporte.':'Global support ticket queue.',
    'Pedidos da conta':'Tickets for account','Abrir ticket':'Open ticket','Abrir ticket de suporte':'Open a support ticket',
    'O pedido ficará associado à conta':'This request will belong to account','Pesquisa e filtros':'Search and filters',
    'Pesquisar':'Search','Assunto ou cliente':'Subject or client','Estado':'Status','Todos':'All','Prioridade':'Priority','Todas':'All',
    'Aplicar filtros':'Apply filters','Notificações':'Notifications','Marcar como lidas':'Mark as read','Pedidos':'Tickets',
    'Não há tickets para apresentar.':'There are no tickets to show.','Serviço associado':'Related service',
    'Descrição':'Description','Enviar pedido':'Submit request','Assunto':'Subject','Conversa':'Conversation',
    'Aberto':'Open','Atualizado':'Updated','Resposta':'Reply','Enviar resposta':'Send reply',
    'Este ticket está fechado.':'This ticket is closed.','Histórico de alterações':'Change history',
    'Guardar alterações':'Save changes','Baixa':'Low','Normal':'Normal','Alta':'High','Urgente':'Urgent',
    'Em análise':'In progress','A aguardar cliente':'Waiting for customer','Resolvido':'Resolved','Fechado':'Closed',
    'Alojamento':'Hosting','Outro':'Other','Sem serviço associado':'No associated service','Tickets':'Tickets','Ticket criado':'Ticket created',
    'Nova resposta':'New reply','Estado alterado':'Status changed','Prioridade alterada':'Priority changed',
    'Estado alterado: Aberto':'Status changed: Open','Estado alterado: Em análise':'Status changed: In progress',
    'Estado alterado: A aguardar cliente':'Status changed: Waiting for customer','Estado alterado: Resolvido':'Status changed: Resolved',
    'Estado alterado: Fechado':'Status changed: Closed','Prioridade alterada: Baixa':'Priority changed: Low',
    'Prioridade alterada: Normal':'Priority changed: Normal','Prioridade alterada: Alta':'Priority changed: High',
    'Prioridade alterada: Urgente':'Priority changed: Urgent','Atualização':'Update',
    'Notificações de tickets por ler':'Unread ticket notifications',
    'Alteração guardada. Atualiza a ficha para ver o estado atual.':'Changes saved. Refresh the account page to see the current state.',
    'O email não confirmou o envio. Reenvia o convite para criar uma ligação nova.':'Email delivery could not be confirmed. Resend the invitation to create a new link.',
    'O envio de email não está disponível neste momento.':'Email delivery is unavailable right now.',
    'Não foi possível enviar a ligação. O contacto pode pedir uma recuperação na página de login.':'The link could not be sent. The contact can request a reset from the login page.',
    'O convite não foi enviado. Tenta novamente.':'The invitation was not sent. Try again.',
    'O acesso já não está disponível nesta conta.':'Access is no longer available for this account.',
    'Não foi possível guardar. Confirma os dados e tenta novamente.':'Could not save. Check the details and try again.',
    'Convite enviado. A ligação é válida durante 48 horas e só pode ser utilizada uma vez.':'Invitation sent. The link is valid for 48 hours and can only be used once.',
    'Já existe um convite por email válido.':'A valid invitation email already exists.',
    'O convite está a ser processado.':'The invitation is being processed.',
    'As sessões do utilizador foram revogadas.':'The user sessions have been revoked.',
    'Ligação de recuperação enviada. Se não chegar, o contacto pode pedi-la na página de login.':'Recovery link sent. If it does not arrive, the contact can request one from the login page.',
    'Alteração guardada.':'Changes saved.',
    'Atualiza o nome da conta utilizado no Mission Control.':'Update the account name used in Mission Control.',
    'Nome da conta':'Account name','Guardar nome':'Save name',
    'Cada contacto usa a identidade existente no Mission Control. As ligações de ativação e recuperação são pessoais, temporárias e de utilização única.':'Each contact uses their existing Mission Control identity. Activation and recovery links are personal, temporary and single-use.',
    'Métodos:':'Methods:','Nenhum método associado':'No sign-in method linked',
    'Convite enviado':'Invitation sent','Envio do convite por confirmar':'Invitation delivery unconfirmed',
    'Último envio falhou':'Last delivery failed','Convite por enviar':'Invitation not sent',
    'Métodos de autenticação indisponíveis':'Sign-in methods unavailable',
    'Convite a ser processado.':'The invitation is being processed.',
    'O envio de convites não está configurado.':'Invitation delivery is not configured.',
    'Ainda não há contactos associados.':'No contacts are linked yet.',
    'Adicionar contacto à conta':'Add a contact to the account',
    'Nome':'Name','Acesso':'Role','Associar contacto':'Link contact',
    'Plano definido':'Plan','Plano contratado':'Assigned plan','Sem plano atribuído.':'No plan assigned.',
    'Atribuir plano':'Assign plan','Escolher plano':'Choose a plan',
    'Criar plano com limites suportados':'Create a plan with supported limits',
    'Nome do plano':'Plan name','Máximo de caixas de email':'Maximum mailboxes',
    'Armazenamento total de email (GiB)':'Total email storage (GiB)',
    'Máximo de bases de dados':'Maximum databases',
    'Máximo de utilizadores SQL':'Maximum SQL users',
    'Funcionalidades incluídas neste plano':'Features included in this plan',
    'Estas opções definem os acessos máximos deste plano. Os acessos de cada contacto são atribuídos em separado.':'These options set the maximum access included in this plan. Each contact is granted access separately.',
    'Criar plano':'Create plan',
    'Os limites aplicam-se apenas aos serviços que os suportam. Não há quota global de sites ou armazenamento nem medição de utilização nesta ficha.':'Limits apply only to services that support them. This page has no global site or storage quota and does not measure usage.',
    'Sem serviços associados.':'No services are associated.',
    'Adicionar serviço':'Add a service','Escolher serviço':'Choose a service',
    'Associar serviço':'Associate service',
    'Associar um serviço regista a contratação no Core; não provisiona automaticamente o recurso no servidor.':'Associating a service records the purchase in Core; it does not provision the resource on the server.',
    'As permissões são atribuídas a contactos ativos. Os limites numéricos são configurados nos planos; utilização medida não está disponível nesta ficha.':'Permissions are granted to active contacts. Numeric limits are set by plans; measured usage is not available on this page.',
    'Gerir permissões':'Manage permissions','Editar planos e limites':'Edit plans and limits',
    'A lista de recursos não está disponível nesta composição.':'The resource list is unavailable in this composition.',
    'Serviço':'Service','Estado conhecido':'Known status',
    'A quota contratada, a quota atribuída pelos serviços e o consumo medido são valores distintos. Nesta versão o limite é monitorizado, não imposto globalmente; nenhum serviço será suspenso automaticamente.':'Contracted quota, quota assigned by services and measured usage are separate values. This version monitors limits but does not enforce them globally; no service is suspended automatically.',
    'Consumo global medido':'Total measured usage','Subtotal medido conhecido':'Known measured subtotal',
    'medições em falta ou desatualizadas':'measurements missing or out of date',
    'Estimativas lógicas (separadas)':'Logical estimates (shown separately)',
    'Bases de dados com estimativa':'Databases with estimates','sem estimativa atual':'no current estimate',
    'Quota atribuída pelos serviços':'Quota assigned by services',
    'Disponível na quota global':'Available global quota','Email — caixas':'Email — mailboxes',
    'Quota atribuída':'Assigned quota','Consumo medido':'Measured usage',
    'medições em falta/desatualizadas':'measurements missing/out of date',
    'Backups (fora da quota global)':'Backups (excluded from global quota)',
    'Subtotal conhecido':'Known subtotal','medições em falta':'measurements missing',
    'Limite':'Limit','Unidade':'Unit','GB (10⁹ bytes)':'GB (10⁹ bytes)',
    'GiB (2³⁰ bytes)':'GiB (2³⁰ bytes)','Guardar quota':'Save quota',
    'Quota guardada e registada na auditoria.':'Quota saved and recorded in the audit log.',
    'Não foi possível guardar a quota.':'Could not save the quota.',
    'Medições por recurso':'Measurements by resource','Consumo':'Usage',
    'Estado':'Status','Última medição':'Last measurement',
    'Ainda não existem medições dos providers.':'No provider measurements are available yet.',
    'Política de backups':'Backup policy','Aplicação':'Application',
    'Medições consideradas atuais até':'Measurements are considered current for',
    'dias':'days','está associado a':'is associated with',
    'Não há relações registadas nesta conta.':'No relationships are recorded for this account.'
  };
  const attrs = {'Início':'Home','Navegação do Mission Control':'Mission Control navigation','Abrir categorias':'Open categories','Início do Mission Control':'Mission Control home','Conta':'Account','Configurações':'Settings','Ações de segurança':'Security actions','Preferências':'Preferences','Tema':'Theme','Idioma':'Language'};
  const nodes = [];
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  while (walker.nextNode()) {
    const node = walker.currentNode;
    const original = node.nodeValue.trim();
    if (Object.prototype.hasOwnProperty.call(translations, original) || /^(Estado|Prioridade) alterado: /.test(original)) {
      const prefix = node.nodeValue.match(/^\s*/)[0];
      const suffix = node.nodeValue.match(/\s*$/)[0];
      nodes.push({node, original, prefix, suffix});
    }
  }
  const attrNodes = Array.from(document.querySelectorAll('[aria-label]')).map(el => ({el, original:el.getAttribute('aria-label')}));
  const placeholderNodes = Array.from(document.querySelectorAll('[placeholder]')).map(el => ({el, original:el.getAttribute('placeholder')}));
  // Avoid presenting another signed-in identity's cached preferences before
  // the Core response arrives. Anonymous first paint follows this browser.
  let serverPreferences = null, csrfToken = null;
  const media=window.matchMedia('(prefers-color-scheme: dark)');
  function effectiveLanguage() {
    if (serverPreferences) return serverPreferences.language;
    const languages = Array.isArray(navigator.languages) && navigator.languages.length
      ? navigator.languages : [navigator.language || ''];
    for (const locale of languages) {
      const primary = String(locale).toLowerCase().replace('_','-').split('-',1)[0];
      if (primary === 'en') return 'en';
      if (primary === 'pt') return 'pt-PT';
    }
    return 'pt-PT';
  }
  function languagePreference() {
    if (serverPreferences) return serverPreferences.language_preference;
    return 'auto';
  }
  function selectedTheme() {
    if (serverPreferences) return serverPreferences.theme;
    return 'system';
  }
  function theme() {
    const choice = selectedTheme();
    const value = choice === 'dark' || choice === 'light' ? choice : (media.matches ? 'dark' : 'light');
    document.documentElement.dataset.theme=value;
    document.querySelectorAll('[data-theme-choice]').forEach(el => el.setAttribute('aria-pressed', String(el.dataset.themeChoice === choice)));
    document.querySelectorAll('[data-theme-toggle]').forEach(el => {
      const en=document.documentElement.lang==='en';
      el.setAttribute('aria-label',en?(value==='dark'?'Switch to light theme':'Switch to dark theme'):(value==='dark'?'Mudar para tema claro':'Mudar para tema escuro'));
      el.title=el.getAttribute('aria-label');
    });
  }
  function language() {
    const locale = effectiveLanguage();
    const value = locale === 'en' ? 'en' : 'pt';
    document.documentElement.lang=locale;
    nodes.forEach(({node,original,prefix,suffix}) => { node.nodeValue=prefix+(value === 'en' ? translations[original] : original)+suffix; });
    document.querySelectorAll('[data-pt][data-en]').forEach(el => {
      el.textContent = value === 'en' ? el.dataset.en : el.dataset.pt;
    });
    document.querySelectorAll('[data-language-toggle]').forEach(el => {
      el.textContent = value === 'en' ? 'PT' : 'English';
    });
    attrNodes.forEach(({el,original}) => {
      let translated = attrs[original];
      const alert = original.match(/^(Ativar|Desativar) alertas para (.+)$/);
      if (alert) translated = (alert[1] === 'Ativar' ? 'Enable alerts for ' : 'Disable alerts for ') + alert[2];
      if (translated) el.setAttribute('aria-label', value === 'en' ? translated : original);
    });
    placeholderNodes.forEach(({el,original}) => {
      if (Object.prototype.hasOwnProperty.call(translations, original)) el.setAttribute('placeholder', value === 'en' ? translations[original] : original);
    });
    document.querySelectorAll('[data-lang-choice]').forEach(el => el.setAttribute('aria-pressed',String(el.dataset.langChoice === languagePreference())));
    document.querySelectorAll('[data-label-pt][data-label-en]').forEach(el => {
      const label=value==='en'?el.dataset.labelEn:el.dataset.labelPt;
      el.setAttribute('data-label',label);
      if(el.hasAttribute('aria-label')) el.setAttribute('aria-label',label);
      if(el.hasAttribute('title')) el.setAttribute('title',label);
    });
    theme();
  }
  const preferenceChannel = typeof BroadcastChannel === 'function'
    ? new BroadcastChannel('47flare-core-preferences-v1') : null;
  function applyServerPreferences(snapshot, broadcast) {
    if (!snapshot || !['auto','pt-PT','en'].includes(snapshot.language_preference)
        || !['pt-PT','en'].includes(snapshot.language)
        || !['system','light','dark'].includes(snapshot.theme)
        || (typeof snapshot.csrf_token !== 'string' && !csrfToken)) return false;
    serverPreferences = {language_preference:snapshot.language_preference,
      language:snapshot.language,theme:snapshot.theme};
    if (typeof snapshot.csrf_token === 'string') csrfToken = snapshot.csrf_token;
    const renderedLanguage = document.documentElement.dataset.corePreferencesRenderedLanguage;
    if (renderedLanguage && renderedLanguage !== (snapshot.language === 'en' ? 'en' : 'pt')) {
      window.location.reload();
      return true;
    }
    language();
    window.dispatchEvent(new CustomEvent('atlas:preferences-changed', {detail:window.AtlasPreferences.current()}));
    if (broadcast && preferenceChannel) preferenceChannel.postMessage(serverPreferences);
    return true;
  }
  if (preferenceChannel) preferenceChannel.addEventListener('message', event => applyServerPreferences(event.data, false));
  window.AtlasPreferences = {
    current: function() { return {language:effectiveLanguage(), language_preference:languagePreference(), theme:selectedTheme()}; },
    translate: function(value) {
      const source = String(value);
      if (effectiveLanguage() !== 'en') return source;
      if (Object.prototype.hasOwnProperty.call(translations, source)) return translations[source];
      const keys = Object.keys(translations).sort((a,b) => b.length - a.length);
      const prefix = keys.find(key => source.startsWith(key));
      return prefix ? translations[prefix] + source.slice(prefix.length) : source;
    },
    subscribe: function(handler) {
      if (typeof handler !== 'function') throw new TypeError('handler_required');
      const listener = event => handler(event.detail);
      window.addEventListener('atlas:preferences-changed', listener);
      return function() { window.removeEventListener('atlas:preferences-changed', listener); };
    },
    set: async function(patch) {
      if (!patch || typeof patch !== 'object' || Array.isArray(patch)
          || Object.keys(patch).length < 1 || Object.keys(patch).some(key => !['language','theme'].includes(key)))
        throw new TypeError('preferences_update_invalid');
      if (Object.prototype.hasOwnProperty.call(patch,'language') && !['auto','pt-PT','en'].includes(patch.language))
        throw new TypeError('language_invalid');
      if (Object.prototype.hasOwnProperty.call(patch,'theme') && !['system','light','dark'].includes(patch.theme))
        throw new TypeError('theme_invalid');
      if (!csrfToken) {
        const initial = await fetch('/api/v1/core/preferences', {credentials:'same-origin',cache:'no-store'});
        if (!initial.ok || !applyServerPreferences(await initial.json())) throw new Error('preferences_unavailable');
      }
      const response = await fetch('/api/v1/core/preferences', {
        method:'PUT', credentials:'same-origin', cache:'no-store',
        headers:{'Content-Type':'application/json','X-CSRF-Token':csrfToken}, body:JSON.stringify(patch)
      });
      if (!response.ok || !applyServerPreferences(await response.json(), true)) throw new Error('preferences_update_failed');
      return window.AtlasPreferences.current();
    }
  };
  fetch('/api/v1/core/preferences', {credentials:'same-origin',cache:'no-store'})
    .then(response => { if (response.ok) return response.json(); throw new Error(response.status === 404 ? 'preferences_api_unavailable' : 'preferences_read_failed'); })
    .then(applyServerPreferences).catch(function() {});
  const menus = Array.from(document.querySelectorAll('.dock details'));
  document.addEventListener('click', function(event) {
    menus.forEach(menu => {
      if (menu.open && (!menu.contains(event.target) || event.target.closest('.popup a'))) {
        menu.open = false;
      }
    });
    const t=event.target.closest('[data-theme-choice]');
    const toggle=event.target.closest('[data-theme-toggle]');
    const l=event.target.closest('[data-lang-choice]');
    const languageToggle=event.target.closest('[data-language-toggle]');
    if(t) window.AtlasPreferences.set({theme:t.dataset.themeChoice}).catch(() => {});
    if(toggle) window.AtlasPreferences.set({theme:document.documentElement.dataset.theme==='dark'?'light':'dark'}).catch(() => {});
    if(l) window.AtlasPreferences.set({language:l.dataset.langChoice}).catch(() => {});
    if(languageToggle) window.AtlasPreferences.set({language:document.documentElement.lang==='en'?'pt-PT':'en'}).catch(() => {});
    const openAccount=event.target.closest('[data-open-account]');
    if(openAccount) {
      const dock=openAccount.closest('.dock');
      const account=dock && dock.querySelector('details:last-of-type');
      const category=openAccount.closest('details');
      if(account) { if(category) category.open=false; account.open=true; account.querySelector('summary').focus(); }
    }
  });
  menus.forEach(menu => menu.addEventListener('toggle', function() {
    if (menu.open) menus.forEach(other => { if (other !== menu) other.open = false; });
  }));
  document.addEventListener('keydown', function(event) {
    if (event.key === 'Escape') menus.forEach(menu => {
      if (menu.open) { menu.open = false; menu.querySelector('summary').focus(); }
    });
  });
  media.addEventListener('change',function(){ if(selectedTheme()==='system') theme(); });
  theme();
  language();
})();

(function(){
 const input=document.getElementById('command-input'), panel=document.getElementById('command-results');
 if(!input || !panel)return;
 const items=Array.from(panel.querySelectorAll('.command-result')),empty=panel.querySelector('.command-empty');let active=-1;
 const norm=s=>s.normalize('NFD').replace(/[\u0300-\u036f]/g,'').toLowerCase().trim();
 function visible(){return items.filter(x=>!x.hidden)}
 function select(i){const list=visible();active=list.length?(i+list.length)%list.length:-1;items.forEach(x=>{x.classList.remove('active');x.setAttribute('aria-selected','false')});if(active>=0){const el=list[active];el.classList.add('active');el.setAttribute('aria-selected','true');input.setAttribute('aria-activedescendant',el.id);el.scrollIntoView({block:'nearest'})}else input.removeAttribute('aria-activedescendant')}
 function open(){panel.hidden=false;input.setAttribute('aria-expanded','true');filter()}
 function close(){panel.hidden=true;input.setAttribute('aria-expanded','false');active=-1;input.removeAttribute('aria-activedescendant');items.forEach(x=>{x.classList.remove('active');x.setAttribute('aria-selected','false')})}
 function filter(){let q=norm(input.value);items.forEach(x=>x.hidden=!norm(x.dataset.search).includes(q));empty.hidden=visible().length>0;active=-1;input.removeAttribute('aria-activedescendant')}
 input.addEventListener('focus',open);input.addEventListener('click',()=>{if(panel.hidden)open()});input.addEventListener('input',filter);
 input.addEventListener('keydown',e=>{if(e.key==='ArrowDown'||e.key==='ArrowUp'){e.preventDefault();if(panel.hidden)open();select(active<0?(e.key==='ArrowDown'?0:visible().length-1):active+(e.key==='ArrowDown'?1:-1))}else if(e.key==='Enter'&&!panel.hidden){const list=visible();if(active>=0&&list[active]){e.preventDefault();location.href=list[active].href}}else if(e.key==='Escape'){e.preventDefault();close()}});
 document.addEventListener('keydown',e=>{if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='k'){e.preventDefault();input.focus();open()}else if(e.key==='Escape'&&!panel.hidden){close();input.focus()}});
 document.addEventListener('pointerdown',e=>{if(!e.target.closest('.command-search'))close()});
})();

(function () {
 function labels(){const en=document.documentElement.lang==='en';document.querySelectorAll('.pin-form button[data-label-pt]').forEach(b=>{b.setAttribute('aria-label',en?b.dataset.labelEn:b.dataset.labelPt);b.title=en?b.dataset.labelEn:b.dataset.labelPt})}
 new MutationObserver(labels).observe(document.documentElement,{attributes:true,attributeFilter:['lang']});labels();
 document.addEventListener('submit',async function(event){
  const form=event.target.closest('.pin-form');if(!form)return;event.preventDefault();
  const hub=form.closest('.mc-hub'), buttons=Array.from(hub.querySelectorAll('.pin-form button')), feedback=hub.querySelector('.pin-feedback'), tool=form.elements.tool.value;buttons.forEach(b=>b.disabled=true);
  try {const response=await fetch(form.getAttribute('action'),{method:'POST',body:new FormData(form),credentials:'same-origin'});if(!response.ok)throw Error('request');const body=await response.text();const next=new DOMParser().parseFromString(body,'text/html').querySelector('.mc-hub');if(!next)throw Error('response');hub.replaceWith(next);labels();const msg=next.querySelector('.pin-feedback');msg.textContent=document.documentElement.lang==='en'?'Quick actions updated.':'Ações rápidas atualizadas.';const match=Array.from(next.querySelectorAll('.pin-card .pin-form')).find(f=>f.elements.tool.value===tool);if(match)match.querySelector('button').focus();}
  catch(error){buttons.forEach(b=>b.disabled=false);feedback.textContent=document.documentElement.lang==='en'?'Could not update quick actions.':'Não foi possível atualizar as ações rápidas.'}
 });
})();
