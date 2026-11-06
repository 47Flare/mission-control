"""Stalwart 0.15 administrative write transport; operational calls remain locked.

The caller must provide authorization, a durable operation journal and
idempotency before this transport can ever be enabled. Its Mission Control
route returns the locked response until OPERATIONAL_WRITES_ENABLED is approved.
"""
import json
from urllib.parse import quote, unquote
import requests
from email_manager import StalwartAdapter, EmailProviderError, DOMAIN, EMAIL

OPERATIONAL_WRITES_ENABLED = False


class WriteUncertain(EmailProviderError):
    """The server may have applied the request; reconcile before any retry."""

    def __init__(self, message='Resultado da operação desconhecido', remote_id=None):
        super().__init__(message)
        self.remote_id = remote_id


class StalwartWriteAdapter(StalwartAdapter):
    def _write(self,method,path,payload):
        if not OPERATIONAL_WRITES_ENABLED:
            raise EmailProviderError('Operações reais de escrita desativadas')
        if not self.base_url or not self.api_key:
            raise EmailProviderError('Fornecedor de email indisponível')
        if method == 'POST':
            if path!='/api/principal' or not isinstance(payload,dict) or payload.get('type') not in ('domain','individual'):
                raise ValueError('unsupported operation')
            if set(payload)-{'type','name','emails','roles','secrets','quota'}: raise ValueError('unsupported operation')
        elif method == 'PATCH':
            prefix='/api/principal/'
            target=unquote(path[len(prefix):]) if path.startswith(prefix) else ''
            self._address(target)
            if path != prefix+quote(target,safe='') or not isinstance(payload,list) or len(payload)!=1 or not isinstance(payload[0],dict):
                raise ValueError('unsupported operation')
            operation=payload[0]
            if set(operation)!={'action','field','value'} or (operation['action'],operation['field']) not in {
                ('set','quota'),('addItem','emails'),('removeItem','emails'),('addItem','secrets')}:
                raise ValueError('unsupported operation')
        else:
            raise ValueError('unsupported operation')
        try:
            response=self.session.request(method,self.base_url+path,json=payload,headers={
                'Authorization':'Bearer '+self.api_key,'Accept':'application/json',
            },timeout=self.timeout,verify=True,allow_redirects=False,stream=True)
            try:
                if response.status_code in (401,403):
                    raise EmailProviderError('Autenticação ou autorização Stalwart recusada')
                if response.status_code != 200:
                    raise WriteUncertain('Resultado da operação desconhecido')
                parts=[];size=0
                for chunk in response.iter_content(65536):
                    size+=len(chunk)
                    if size>2*1024*1024: raise WriteUncertain('Resultado da operação desconhecido')
                    parts.append(chunk)
                result=json.loads(b''.join(parts))
            finally:
                response.close()
        except EmailProviderError:
            raise
        except (requests.RequestException,ValueError,TypeError):
            raise WriteUncertain('Resultado da operação desconhecido') from None
        if not isinstance(result,dict) or 'error' in result or 'data' not in result:
            raise WriteUncertain('Resultado da operação desconhecido')
        if result['data'] is not None and type(result['data']) is not int:
            raise WriteUncertain('Resultado da operação desconhecido')
        return result['data']

    @staticmethod
    def _domain(name):
        if not isinstance(name,str) or not DOMAIN.fullmatch(name): raise ValueError('invalid domain')
        return name

    @staticmethod
    def _address(address):
        if not isinstance(address,str) or not EMAIL.fullmatch(address) or not DOMAIN.fullmatch(address.rsplit('@',1)[1]):
            raise ValueError('invalid address')
        return address

    def create_domain(self,domain):
        name=self._domain(domain)
        if not OPERATIONAL_WRITES_ENABLED: raise EmailProviderError('Operações reais de escrita desativadas')
        try: existing=self.list_principals('domain')
        except EmailProviderError: raise EmailProviderError('Pré-verificação indisponível') from None
        if any(x.get('name')==name for x in existing): raise EmailProviderError('Domínio já existe')
        ident=self._write('POST','/api/principal',{'type':'domain','name':name})
        if type(ident) is not int: raise WriteUncertain('Resultado da operação desconhecido')
        try: matches=[x for x in self.list_principals('domain') if x.get('name')==name and x.get('id')==ident]
        except EmailProviderError: raise WriteUncertain('Resultado da operação desconhecido') from None
        if len(matches)!=1: raise WriteUncertain('Resultado da operação desconhecido')
        return {'id':ident,'state':'confirmed'}

    def create_individual(self,address,quota):
        address=self._address(address)
        if type(quota) is not int or quota<=0: raise ValueError('invalid quota')
        if not OPERATIONAL_WRITES_ENABLED: raise EmailProviderError('Operações reais de escrita desativadas')
        try: existing=self.list_principals('individual')
        except EmailProviderError: raise EmailProviderError('Pré-verificação indisponível') from None
        if any(address in x.get('emails',[]) or x.get('name')==address for x in existing): raise EmailProviderError('Endereço já existe')
        ident=self._write('POST','/api/principal',{'type':'individual','name':address,'emails':[address],
            'roles':['user'],'secrets':[],'quota':quota})
        if type(ident) is not int: raise WriteUncertain('Resultado da operação desconhecido')
        try: matches=[x for x in self.list_principals('individual') if x.get('id')==ident and address in x.get('emails',[]) and x.get('quota')==quota]
        except EmailProviderError: raise WriteUncertain(remote_id=ident) from None
        if len(matches)!=1: raise WriteUncertain(remote_id=ident)
        return {'id':ident,'state':'confirmed'}

    def read_individual_identity(self,address):
        """Read a safe identity projection for one address; never return secrets."""
        address=self._address(address)
        principals=self.list_principals('individual')
        matches=[x for x in principals if x.get('name')==address or address in x.get('emails',[])]
        if len(matches)>1:
            raise EmailProviderError('Identidade do recurso ambígua')
        if not matches:
            return None
        item=matches[0]
        ident=item.get('id')
        if type(ident) is not int or ident<0:
            raise EmailProviderError('Identidade do recurso inválida')
        return {'id':ident,'emails':list(item.get('emails',[])),'name':item.get('name'),
                'quota':item.get('quota')}

    def set_quota(self,address,ident,quota):
        address=self._address(address)
        if type(ident) is not int or type(quota) is not int or quota<=0: raise ValueError('invalid input')
        if not OPERATIONAL_WRITES_ENABLED: raise EmailProviderError('Operações reais de escrita desativadas')
        try: matches=[x for x in self.list_principals('individual') if x.get('id')==ident and address in x.get('emails',[])]
        except EmailProviderError: raise WriteUncertain('Resultado da operação desconhecido') from None
        if len(matches)!=1: raise EmailProviderError('Identidade do recurso não confirmada')
        self._write('PATCH','/api/principal/'+quote(address,safe=''),[{'action':'set','field':'quota','value':quota}])
        try: matches=[x for x in self.list_principals('individual') if x.get('id')==ident and address in x.get('emails',[]) and x.get('quota')==quota]
        except EmailProviderError: raise WriteUncertain('Resultado da operação desconhecido') from None
        if len(matches)!=1: raise WriteUncertain('Resultado da operação desconhecido')
        return {'id':ident,'state':'confirmed'}

    def change_alias(self,address,ident,alias,add=True):
        address=self._address(address);alias=self._address(alias)
        if type(ident) is not int or type(add) is not bool or alias==address: raise ValueError('invalid input')
        if not OPERATIONAL_WRITES_ENABLED: raise EmailProviderError('Operações reais de escrita desativadas')
        try: principals=self.list_principals('individual')
        except EmailProviderError: raise WriteUncertain('Resultado da operação desconhecido') from None
        matches=[x for x in principals if x.get('id')==ident and address in x.get('emails',[])]
        if len(matches)!=1: raise EmailProviderError('Identidade do recurso não confirmada')
        owners=[x for x in principals if alias in x.get('emails',[])]
        if add and owners: raise EmailProviderError('Endereço já existe')
        if not add and (len(owners)!=1 or owners[0].get('id')!=ident):
            raise EmailProviderError('Identidade do recurso não confirmada')
        self._write('PATCH','/api/principal/'+quote(address,safe=''),[
            {'action':'addItem' if add else 'removeItem','field':'emails','value':alias}])
        try: principals=self.list_principals('individual')
        except EmailProviderError: raise WriteUncertain('Resultado da operação desconhecido') from None
        matches=[x for x in principals if x.get('id')==ident and address in x.get('emails',[])]
        if len(matches)!=1 or (alias in matches[0].get('emails',[])) != add:
            raise WriteUncertain('Resultado da operação desconhecido')
        return {'id':ident,'state':'confirmed'}

    def add_password_hash(self,address,ident,password_hash):
        """Add an approved SHA-512 crypt credential; login must be verified separately.

        This does not remove existing credentials and therefore is not a password
        rotation. The caller is responsible for securely hashing and retaining no
        credential in the operation journal or logs.
        """
        address=self._address(address)
        if type(ident) is not int or not isinstance(password_hash,str) or not password_hash.startswith('$6$') or len(password_hash)>200:
            raise ValueError('invalid credential')
        if not OPERATIONAL_WRITES_ENABLED: raise EmailProviderError('Operações reais de escrita desativadas')
        try: matches=[x for x in self.list_principals('individual') if x.get('id')==ident and address in x.get('emails',[])]
        except EmailProviderError: raise WriteUncertain('Resultado da operação desconhecido') from None
        if len(matches)!=1: raise EmailProviderError('Identidade do recurso não confirmada')
        self._write('PATCH','/api/principal/'+quote(address,safe=''),[{'action':'addItem','field':'secrets','value':password_hash}])
        return {'id':ident,'state':'accepted_unverified'}
