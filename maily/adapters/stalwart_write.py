"""Legacy Stalwart 0.15 transport and locked JMAP 1.x write primitives.

The caller must provide authorization, a durable operation journal and
idempotency before this transport can ever be enabled. Its Mission Control
route returns the locked response until OPERATIONAL_WRITES_ENABLED is approved.
"""
import json
import base64
import hashlib
import secrets
import imaplib
import smtplib
import socket
import ssl
from urllib.parse import quote, unquote
import requests
from maily.adapters.stalwart import StalwartAdapter, DOMAIN, EMAIL
from maily.errors import EmailProviderError

OPERATIONAL_WRITES_ENABLED = False
TEST_WRITE_AUTHORIZED = False
TEST_WRITE_SCOPE = {}
# The 0.15.5 endpoint resolves a name at mutation time and does not expose a
# verified conditional ID precondition. Keep real credential PATCHes closed.
C4_ATOMIC_ID_PRECONDITION_VERIFIED = False

JMAP_WRITE_ENABLED = False
JMAP_CAPABILITIES = ('urn:ietf:params:jmap:core', 'urn:stalwart:jmap')


class JmapWriteAdapter(StalwartAdapter):
    """Fail-closed JMAP set adapter for Stalwart 1.x.

    This deliberately exposes only the JMAP envelope and result validation.
    Workflow methods remain disabled until the Core journal can persist JMAP's
    opaque string IDs and the operations have been exercised against an isolated
    current-version server.
    """
    def set_object(self, object_name, create=None, update=None, destroy=None):
        if object_name not in ('Domain', 'Account', 'MailingList'):
            raise ValueError('unsupported JMAP object')
        if not JMAP_WRITE_ENABLED:
            raise EmailProviderError('Escritas JMAP reais desativadas')
        args = {}
        if create is not None:
            args['create'] = create
        if update is not None:
            args['update'] = update
        if destroy is not None:
            args['destroy'] = destroy
        if not args or any(not isinstance(value, dict) for value in args.values()):
            raise ValueError('invalid JMAP set arguments')
        # Do not allow account privilege/credential changes through a generic
        # update call. Dedicated, journal-backed workflows are still required.
        if object_name == 'Account' and (create is not None or update is not None):
            raise EmailProviderError('Fluxo de conta JMAP ainda não validado')
        try:
            result = self._jmap('x:' + object_name + '/set', args)
        except EmailProviderError:
            raise WriteUncertain() from None
        for key in ('created', 'updated', 'destroyed', 'notCreated', 'notUpdated', 'notDestroyed'):
            if key in result and not isinstance(result[key], dict):
                raise WriteUncertain('Resposta JMAP de escrita inválida')
        if any(result.get('not' + key[0].upper() + key[1:]) for key in ('created', 'updated', 'destroyed')):
            raise EmailProviderError('Operação JMAP recusada')
        return result


class WriteUncertain(EmailProviderError):
    """The server may have applied the request; reconcile before any retry."""

    def __init__(self, message='Resultado da operação desconhecido', remote_id=None):
        super().__init__(message)
        self.remote_id = remote_id


class SimulatedWriteTransport:
    """In-memory response fixture; it has no network-capable dependency."""
    def __init__(self):
        self.calls=[]
        self.body=b'{"data":42}'
        self.status=200
        self.timeout=False

    def send(self,method,url,payload):
        if type(self.calls) is not list or type(self.body) is not bytes or type(self.status) is not int or type(self.timeout) is not bool:
            raise ValueError('invalid simulated transport state')
        self.calls.append((method,url,payload))
        if self.timeout: raise requests.Timeout('simulated timeout')
        if self.status in (401,403): raise EmailProviderError('Autenticação ou autorização Stalwart recusada')
        if self.status!=200 or len(self.body)>2*1024*1024: raise WriteUncertain()
        try: result=json.loads(self.body)
        except (ValueError,TypeError): raise WriteUncertain() from None
        if not isinstance(result,dict) or 'error' in result or 'data' not in result or (result['data'] is not None and type(result['data']) is not int):
            raise WriteUncertain()
        return result['data']


class StalwartWriteAdapter(StalwartAdapter):
    def __init__(self,*args,write_transport=None,**kwargs):
        if write_transport is not None and type(write_transport) is not SimulatedWriteTransport:
            raise ValueError('unsupported write transport')
        super().__init__(*args,**kwargs)
        self._simulated_write_transport=write_transport
        self._approved_created_principals={}
        self._credential_operation_id=None
        self._credential_principal_name=None

    def bind_credential_operation(self,operation_id):
        """Revalidate a journal-backed recovery; no browser-provided identity is trusted."""
        self._credential_operation_id=None
        self._credential_principal_name=None
        from flask import has_request_context
        from maily.core_adapter import core
        from maily.services import mail_lab_engine as engine
        if not has_request_context() or not core.identity.is_superadmin():
            raise EmailProviderError('Autorização administrativa necessária')
        if not isinstance(operation_id,str) or not operation_id:
            raise EmailProviderError('Operação inválida')
        with core.repository.transaction() as db:
            op=db.execute('SELECT * FROM lab_mail_operations WHERE id=?',(operation_id,)).fetchone()
            if not op or op['action']!='create_account' or op['state'] not in ('pending','uncertain') or op['resource_state']!='confirmed' or op['credential_state']!='pending' or not op['remote_id'] or not op['remote_name']:
                raise EmailProviderError('Operação não elegível')
            if not db.execute("SELECT 1 FROM lab_mail_credential_attempts WHERE operation_id=? AND client_id=? AND state='pending'",(operation_id,op['client_id'])).fetchone():
                raise EmailProviderError('Tentativa explícita necessária')
            if not engine.authorised(db,op['client_id'],op['domain']):
                raise EmailProviderError('Autorização revogada')
            try: ident=int(op['remote_id'])
            except (TypeError,ValueError): raise EmailProviderError('Identidade remota inválida') from None
            address=op['address'];domain=op['domain'];quota=op['quota'];principal_name=op['remote_name']
            if not isinstance(principal_name,str) or not principal_name or principal_name!=address:
                raise EmailProviderError('Nome canónico não confirmado')
            self._require_test_scope('set_credential',address,quota,ident)
            if domain!=TEST_WRITE_SCOPE.get('domain') or address.rsplit('@',1)[-1]!=domain:
                raise EmailProviderError('Domínio fora da allowlist')
        observed=self.read_individual_identity(address)
        if not isinstance(observed,dict) or observed.get('id')!=ident or observed.get('type')!='individual' or observed.get('name')!=principal_name or address not in observed.get('emails',[]) or observed.get('quota')!=quota:
            raise EmailProviderError('Identidade remota não confirmada')
        if not core.identity.is_superadmin():
            raise EmailProviderError('Autorização administrativa necessária')
        self._require_test_scope('set_credential',address,quota,ident)
        if domain!=TEST_WRITE_SCOPE.get('domain'):
            raise EmailProviderError('Domínio fora da allowlist')
        with core.repository.transaction() as db:
            fresh=db.execute('SELECT * FROM lab_mail_operations WHERE id=?',(operation_id,)).fetchone()
            if not fresh or fresh['action']!='create_account' or fresh['state'] not in ('pending','uncertain') or fresh['resource_state']!='confirmed' or fresh['credential_state']!='pending' or (fresh['client_id'],fresh['domain'],fresh['address'],fresh['quota'],fresh['remote_id'],fresh['remote_name'])!=(op['client_id'],domain,address,quota,op['remote_id'],principal_name) or not engine.authorised(db,fresh['client_id'],domain) or not db.execute("SELECT 1 FROM lab_mail_credential_attempts WHERE operation_id=? AND client_id=? AND state='pending'",(operation_id,fresh['client_id'])).fetchone():
                raise EmailProviderError('Autorização ou operação alterada')
        self._credential_operation_id=operation_id
        self._credential_principal_name=principal_name
        return ident

    @staticmethod
    def _require_test_scope(operation,address,quota=None,ident=None):
        scope=TEST_WRITE_SCOPE
        if not OPERATIONAL_WRITES_ENABLED or not TEST_WRITE_AUTHORIZED:
            raise EmailProviderError('Escritas de teste reais desativadas')
        if (operation not in scope.get('operations', ()) or address != scope.get('address')
                or '@' not in address or address.rsplit('@',1)[1] != scope.get('domain')
                or (quota is not None and quota != scope.get('quota'))):
            raise EmailProviderError('Operação fora da allowlist')
        if operation=='set_credential' and (type(ident) is not int or ident<0):
            raise EmailProviderError('Identidade remota não autorizada')

    def _write(self,method,path,payload):
        # Even a test that temporarily flips the operational flag must never
        # turn its real requests.Session into a live Stalwart transport.
        try:
            from flask import current_app, has_app_context
            if has_app_context() and current_app.testing and isinstance(self.session,requests.Session):
                raise EmailProviderError('Transporte real desativado em testes')
        except ImportError:
            pass
        if method=='DELETE':
            raise ValueError('unsupported operation')
        if not self.base_url or not self.api_key:
            raise EmailProviderError('Fornecedor de email indisponível')
        if self._simulated_write_transport is None:
            if not OPERATIONAL_WRITES_ENABLED or not TEST_WRITE_AUTHORIZED:
                raise EmailProviderError('Operações reais de escrita desativadas')
            self._authorize_real_write(method,path,payload)
        if method == 'POST':
            if path!='/api/principal' or not isinstance(payload,dict) or payload.get('type') not in ('domain','individual'):
                raise ValueError('unsupported operation')
            if set(payload)-{'type','name','emails','roles','secrets','quota'}: raise ValueError('unsupported operation')
        elif method == 'PATCH':
            prefix='/api/principal/'
            target=unquote(path[len(prefix):]) if path.startswith(prefix) else ''
            if target.isdigit():
                if not target.isascii() or str(int(target))!=target: raise ValueError('unsupported operation')
            else:
                self._address(target)
            if path != prefix+quote(target,safe='') or not isinstance(payload,list) or len(payload)!=1 or not isinstance(payload[0],dict):
                raise ValueError('unsupported operation')
            operation=payload[0]
            if set(operation)!={'action','field','value'} or (operation['action'],operation['field']) not in {
                ('set','quota'),('addItem','emails'),('removeItem','emails'),('addItem','secrets')}:
                raise ValueError('unsupported operation')
        else:
            raise ValueError('unsupported operation')
        if self._simulated_write_transport is not None:
            if type(self._simulated_write_transport) is not SimulatedWriteTransport:
                raise EmailProviderError('Transporte simulado inválido')
            try:
                return SimulatedWriteTransport.send(self._simulated_write_transport,method,self.base_url+path,payload)
            except requests.RequestException:
                raise WriteUncertain() from None
        return self._send_real(method,path,payload)

    def _authorize_real_write(self,method,path,payload):
        if method == 'POST':
            if path!='/api/principal' or not isinstance(payload,dict) or payload.get('type')!='individual' or set(payload)!={'type','name','emails','roles','secrets','quota'}: raise EmailProviderError('Operação fora da allowlist')
            address=payload.get('name','')
            self._require_test_scope('create_individual',address,payload.get('quota'))
            secrets_value=payload.get('secrets')
            if (payload.get('emails')!=[address] or not isinstance(secrets_value,list)
                    or len(secrets_value)>1 or (secrets_value and not _valid_pbkdf2_hash(secrets_value[0]))
                    or payload.get('roles')!=['user']):
                raise EmailProviderError('Operação fora da allowlist')
        elif method == 'PATCH':
            address=TEST_WRITE_SCOPE.get('address','')
            ident=self.bind_credential_operation(self._credential_operation_id)
            self._require_test_scope('set_credential',address,ident=ident)
            if path != '/api/principal/'+quote(self._credential_principal_name,safe='') or not isinstance(payload,list) or len(payload)!=1 or not isinstance(payload[0],dict) or (payload[0].get('action'),payload[0].get('field'))!=('addItem','secrets'):
                raise EmailProviderError('Operação fora da allowlist')
        else:
            raise EmailProviderError('Operação fora da allowlist')

    def _send_real(self,method,path,payload):
        # Recheck at the only network dispatch point, even if called directly.
        from flask import current_app, has_app_context
        if has_app_context() and current_app.testing:
            raise EmailProviderError('Transporte real desativado em testes')
        if not OPERATIONAL_WRITES_ENABLED or not TEST_WRITE_AUTHORIZED:
            raise EmailProviderError('Operações reais de escrita desativadas')
        self._authorize_real_write(method,path,payload)
        if method=='PATCH' and not C4_ATOMIC_ID_PRECONDITION_VERIFIED:
            raise EmailProviderError('PATCH bloqueado: identidade remota sem condição atómica verificada')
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

    def create_individual(self,address,quota,password=None):
        address=self._address(address)
        if type(quota) is not int or quota<=0: raise ValueError('invalid quota')
        if password is not None and (not isinstance(password,str) or not password or len(password)>1024):
            raise ValueError('invalid credential')
        if not OPERATIONAL_WRITES_ENABLED: raise EmailProviderError('Operações reais de escrita desativadas')
        try: existing=self.list_principals('individual')
        except EmailProviderError: raise EmailProviderError('Pré-verificação indisponível') from None
        if any(address in x.get('emails',[]) or x.get('name')==address for x in existing): raise EmailProviderError('Endereço já existe')
        # Stalwart 0.15.5 stores the supplied secret directly. Hash the
        # temporary password here, in memory, using a verifier-supported format.
        secret_hash=hash_password_ephemeral(password) if password is not None else None
        payload={'type':'individual','name':address,'emails':[address],
            'roles':['user'],'secrets':[secret_hash] if secret_hash is not None else [],'quota':quota}
        try:
            ident=self._write('POST','/api/principal',payload)
        finally:
            secret_hash=None
            payload=None
        if type(ident) is not int: raise WriteUncertain('Resultado da operação desconhecido')
        try: matches=[x for x in self.list_principals('individual')
                      if x.get('id')==ident and x.get('type')=='individual' and x.get('name')==address
                      and address in x.get('emails',[]) and x.get('quota')==quota]
        except EmailProviderError: raise WriteUncertain(remote_id=ident) from None
        if len(matches)!=1: raise WriteUncertain(remote_id=ident)
        self._approved_created_principals[address]=ident
        return {'id':ident,'state':'confirmed',
                'credential_state':'accepted' if password is not None else 'not_configured'}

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
        return {'id':ident,'type':item.get('type'),'emails':list(item.get('emails',[])),'name':item.get('name'),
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
        """Add a supported password hash; login must be verified separately.

        This does not remove existing credentials and therefore is not a password
        rotation. The caller is responsible for securely hashing and retaining no
        credential in the operation journal or logs.
        """
        address=self._address(address)
        if type(ident) is not int or ident<0 or not _valid_pbkdf2_hash(password_hash):
            raise ValueError('invalid credential')
        if not OPERATIONAL_WRITES_ENABLED: raise EmailProviderError('Operações reais de escrita desativadas')
        try: matches=[x for x in self.list_principals('individual') if x.get('id')==ident and address in x.get('emails',[])]
        except EmailProviderError: raise WriteUncertain('Resultado da operação desconhecido') from None
        if len(matches)!=1: raise EmailProviderError('Identidade do recurso não confirmada')
        name=self._credential_principal_name if self._simulated_write_transport is None else address
        if not name: raise EmailProviderError('Nome canónico não confirmado')
        self._write('PATCH','/api/principal/'+quote(name,safe=''),[{'action':'addItem','field':'secrets','value':password_hash}])
        return {'id':ident,'state':'accepted_unverified'}

    def add_password(self,address,ident,password):
        """Hash the temporary password in memory and add it to the exact principal."""
        if not isinstance(password,str) or not password or len(password)>1024:
            raise ValueError('invalid credential')
        password_hash=hash_password_ephemeral(password)
        try:
            return self.add_password_hash(address,ident,password_hash)
        finally:
            password_hash=None

    def verify_mail_auth(self,address,password):
        """Test IMAP and SMTP AUTH only; never select/read a mailbox or send a message."""
        try:
            from flask import current_app, has_app_context
            if has_app_context() and current_app.testing:
                raise EmailProviderError('Autenticação real desativada em testes')
        except ImportError:
            pass
        address=self._address(address)
        if not isinstance(password,str) or not password:
            raise ValueError('invalid credential')
        context=ssl.create_default_context()
        result={}
        imap=None
        try:
            imap=imaplib.IMAP4_SSL('mx.47flare.com',993,ssl_context=context,timeout=self.timeout)
            status,_=imap.login(address,password)
            result['imap']='verified' if status.upper()=='OK' else 'failed'
        except imaplib.IMAP4.error:
            result['imap']='failed'
        except (OSError,ssl.SSLError,socket.timeout):
            result['imap']='uncertain'
        finally:
            if imap is not None:
                try: imap.logout()
                except Exception: pass

        smtp=None
        try:
            smtp=smtplib.SMTP_SSL('mx.47flare.com',465,timeout=self.timeout,context=context)
            smtp.ehlo()
            smtp.login(address,password)
            result['smtp']='verified'
        except smtplib.SMTPAuthenticationError:
            result['smtp']='failed'
        except (OSError,ssl.SSLError,socket.timeout,smtplib.SMTPException):
            result['smtp']='uncertain'
        finally:
            if smtp is not None:
                try: smtp.quit()
                except Exception: pass
        return result


def hash_password_ephemeral(password, iterations=600_000):
    """Return an RFC 8018 PBKDF2-SHA256 PHC string compatible with Stalwart 0.15.5."""
    if (not isinstance(password,str) or not password or len(password)>1024
            or type(iterations) is not int or not 1_000 <= iterations <= 2_000_000):
        raise ValueError('invalid credential')
    salt=secrets.token_bytes(16)
    digest=hashlib.pbkdf2_hmac('sha256',password.encode('utf-8'),salt,iterations,dklen=32)
    encode=lambda value: base64.b64encode(value).decode('ascii').rstrip('=')
    return f'$pbkdf2-sha256$i={iterations}${encode(salt)}${encode(digest)}'


def _valid_pbkdf2_hash(value):
    if not isinstance(value,str) or len(value)>300: return False
    parts=value.split('$')
    if len(parts)!=5 or parts[0]!='' or parts[1]!='pbkdf2-sha256' or not parts[2].startswith('i='): return False
    try:
        iterations=int(parts[2][2:])
        decode=lambda part: base64.b64decode(part+'='*((4-len(part)%4)%4),validate=True)
        salt=decode(parts[3]);digest=decode(parts[4])
    except (ValueError,TypeError): return False
    return 1_000<=iterations<=2_000_000 and len(salt)>=16 and len(digest)==32
