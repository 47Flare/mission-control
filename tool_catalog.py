"""Navigation metadata; routes retain their own authorization checks."""
# category, name, description, admin path, client path, state, icon
TOOLS = (
 ('Websites e alojamento|Websites & hosting','Alojamentos|Hosting','Inventário e associações de alojamento.|Hosting inventory and assignments.','/dashboard/hosting','/dashboard/client/hosting','inventory','⌂'),
 ('Websites e alojamento|Websites & hosting','PHP Manager|PHP Manager','Perfis no painel; não aplicados ao servidor.|Panel profiles are not applied to the server.','/dashboard/php','/dashboard/client/php','partial','</>'),
 ('Websites e alojamento|Websites & hosting','Recursos|Resources','Utilização e limites pretendidos no painel.|Usage and desired panel limits.','/dashboard/resources','/dashboard/client/resources','partial','◫'),
 ('Domínios e monitorização|Domains & monitoring','Configuração de domínios|Domain settings','Não altera DNS nem certificados.|Does not change DNS or certificates.','/dashboard/domain-config','/dashboard/client/domains','partial','◎'),
 ('Domínios e monitorização|Domains & monitoring','Monitorização e incidentes|Monitoring & incidents','Estado de domínios e histórico de incidentes.|Domain status and incident history.','/dashboard/domains','/dashboard/client/history','operational','◉'),
 ('Dados e comunicação|Data & communication','Bases de dados|Databases','Metadados; operações SQL indisponíveis.|Metadata; SQL operations unavailable.','/dashboard/databases','/dashboard/client/databases','inventory','▤'),
 ('Dados e comunicação|Data & communication','Email|Email','Inventário remoto; escritas reais bloqueadas.|Remote inventory; live writes are locked.','/dashboard/email','/dashboard/client/email','inventory','✉'),
 ('Suporte|Support','Tickets|Tickets','Acompanha os pedidos de suporte.|Follow support requests.','/dashboard/tickets','/dashboard/tickets','operational','◇'),
 ('Infraestrutura|Infrastructure','Servidores|Servers','Inventário e recursos associados.|Inventory and associated resources.','/dashboard/servers','/dashboard/client/servers','inventory','▥'),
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
