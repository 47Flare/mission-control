"""Navigation metadata; routes retain their own authorization checks."""
# category, name, description, admin path, client path, state, icon
TOOLS = (
 ('Sites e alojamento|Websites & hosting','Alojamentos|Hosting','Consulte os sites e serviços de alojamento associados à conta.|View the websites and hosting services linked to the account.','/dashboard/hosting','/dashboard/client/hosting','inventory','⌂'),
 ('Sites e alojamento|Websites & hosting','PHP|PHP','Consulte as definições PHP disponíveis para os sites.|View the PHP settings available for the websites.','/dashboard/php','/dashboard/client/php','partial','</>'),
 ('Sites e alojamento|Websites & hosting','Utilização|Usage','Consulte a utilização e os limites dos serviços da conta.|View account service usage and limits.','/dashboard/resources','/dashboard/client/resources','partial','◫'),
 ('Domínios|Domains','Domínios|Domains','Consulte os domínios e os serviços associados à conta.|View the domains and services linked to the account.','/dashboard/domain-config','/dashboard/client/domains','partial','◎'),
 ('Domínios|Domains','Alertas|Alerts','Consulte alertas e atividade dos seus domínios.|View alerts and activity for your domains.','/dashboard/domains','/dashboard/client/history','operational','◉'),
 ('Bases de dados|Databases','Bases de dados|Databases','Consulte as bases de dados associadas à conta.|View the databases linked to the account.','/dashboard/databases','/dashboard/client/databases','inventory','▤'),
 ('Email|Email','Email|Email','Consulte os domínios e as caixas de correio da conta.|View the email domains and mailboxes on the account.','/dashboard/email','/dashboard/client/email','inventory','✉'),
 ('Suporte|Support','Tickets|Tickets','Acompanha os pedidos de suporte.|Follow support requests.','/dashboard/tickets','/dashboard/tickets','operational','◇'),
 ('Infraestrutura|Infrastructure','Servidores|Servers','Consulte os servidores associados aos seus serviços.|View the servers linked to your services.','/dashboard/servers','/dashboard/client/servers','inventory','▥'),
 ('Administração|Administration','Clientes e permissões|Clients & permissions','Contas, acessos e delegações.|Accounts, access and delegations.','/dashboard/clients',None,'operational','♙'),
 ('Administração|Administration','Atividade registada|Activity log','Alterações e eventos registados.|Recorded changes and events.','/dashboard/activity',None,'operational','≡'),
 ('Infraestrutura|Infrastructure','Settings|Settings','Configurações de infraestrutura do Mission Control.|Mission Control infrastructure settings.','/dashboard/settings/infrastructure/mail',None,'partial','⚙'),
)

def visible_tools(admin, client_paths=(), *, path_available=None):
    """Client paths come from effective permissions and available resources."""
    result=[]
    for category,name,description,admin_path,client_path,state,icon in TOOLS:
        path=admin_path if admin else client_path
        if not path or (not admin and path not in client_paths):
            continue
        if path_available is not None and not path_available(path):
            continue
        result.append(dict(category=category.split('|'), name=name.split('|'), description=description.split('|'), path=path, state=state, icon=icon))
    return result
