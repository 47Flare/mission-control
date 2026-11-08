"""Stalwart 0.15 read adapter and non-networking HTTP contract fixtures."""
import re
import json
from urllib.parse import urlsplit
import requests
from requests.adapters import HTTPAdapter
from urllib3 import PoolManager
from flask import current_app, has_app_context
from maily.core_adapter import MailyHostUnavailable, core
from maily.domain import DOMAIN, EMAIL
from maily.errors import EmailProviderError

ID = re.compile(r'[0-9a-f]{32}\Z')
OPERATIONS = frozenset(('create_domain', 'create_account', 'suspend_account', 'reactivate_account', 'delete_account'))
READ_FIELDS = frozenset(('id', 'type', 'name', 'emails', 'quota', 'usedQuota'))
DNS_FIELDS = frozenset(('type', 'name', 'content'))
API_HOSTNAME = 'mx.47flare.com'

class StalwartAdapter:
    """Fail-closed compatibility adapter; only explicit, fixed GET operations exist."""
    def __init__(self, base_url=None, api_key=None, api_key_id=None, timeout=5, session=None):
        try:
            configuration = core.configuration
        except MailyHostUnavailable:
            # Keep construction inert for legacy callers outside a composed
            # Flask host. Empty values cannot select a provider or open a socket.
            configuration = None
        configured_url = configuration.get('STALWART_API_URL', '') if configuration else ''
        configured_key = configuration.get_secret('STALWART_API_KEY', '') if configuration else ''
        configured_key_id = configuration.get_secret('STALWART_API_KEY_ID', '') if configuration else ''
        self.base_url = (base_url if base_url is not None else configured_url).rstrip('/')
        self.api_key = api_key if api_key is not None else configured_key
        self.api_key_id = api_key_id if api_key_id is not None else configured_key_id
        self.timeout = timeout
        self.session = session or requests.Session()
        try:
            parsed = urlsplit(self.base_url)
            port = parsed.port
        except ValueError as exc:
            raise EmailProviderError('Configuração HTTPS inválida') from exc
        if self.base_url and (parsed.scheme != 'https' or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment):
            raise EmailProviderError('Configuração HTTPS inválida')
        if self.base_url and (parsed.path not in ('', '/') or port not in (None, 443) or parsed.hostname.lower() not in ('mx.47flare.com', '192.168.1.200')):
            raise EmailProviderError('Destino Stalwart não autorizado')
        # The BO historically targets the private IP while the certificate is for this name.
        if self.base_url and parsed.hostname:
            self.session.mount('https://', _SNIAdapter(API_HOSTNAME))

    def _get(self, path, params=None):
        if not self.base_url or not self.api_key:
            raise EmailProviderError('Fornecedor de email indisponível')
        url = self.base_url + path
        try:
            response = self.session.get(url, params=params, headers={
                'Authorization': 'Bearer ' + self.api_key,
                'Accept': 'application/json',
            }, timeout=self.timeout, verify=True, allow_redirects=False, stream=True)
            if 300 <= response.status_code < 400:
                response.close()
                raise EmailProviderError('Redirecionamento rejeitado')
            if response.status_code in (401, 403):
                response.close()
                raise EmailProviderError('Autenticação ou autorização Stalwart recusada')
            if response.status_code != 200:
                response.close()
                raise EmailProviderError('Stalwart indisponível')
            chunks=[];size=0
            for chunk in response.iter_content(65536):
                size += len(chunk)
                if size > 2 * 1024 * 1024:
                    response.close()
                    raise EmailProviderError('Resposta Stalwart excede o limite')
                chunks.append(chunk)
            response.close()
            data = json.loads(b''.join(chunks))
        except EmailProviderError:
            raise
        except requests.Timeout as exc:
            raise EmailProviderError('Tempo limite ao consultar Stalwart') from exc
        except requests.RequestException as exc:
            raise EmailProviderError('Falha de ligação ao Stalwart') from exc
        except (ValueError, TypeError) as exc:
            raise EmailProviderError('Resposta Stalwart inválida') from exc
        if not isinstance(data, dict):
            raise EmailProviderError('Resposta Stalwart inválida')
        return data

    def list_principals(self, resource_type):
        if resource_type not in ('domain', 'individual'):
            raise ValueError('unsupported resource type')
        params = {'types': resource_type, 'limit': 100}
        if resource_type == 'domain':
            params['fields'] = 'name'
        else:
            # Name is part of the identity binding used by the transactional
            # mailbox flow. Keep secrets out of this projection.
            params['fields'] = 'name,emails,quota,usedQuota'
        data = self._get('/api/principal', params)
        block = data.get('data', data)
        items = block.get('items') if isinstance(block, dict) else None
        if not isinstance(items, list):
            raise EmailProviderError('Formato de inventário Stalwart inválido')
        total = block.get('total') if isinstance(block, dict) else None
        if isinstance(total, int) and total > len(items):
            raise EmailProviderError('Inventário incompleto: paginação necessária')
        output = []
        for item in items:
            if not isinstance(item, dict) or set(item) - READ_FIELDS:
                raise EmailProviderError('Campos inesperados na resposta Stalwart')
            if item.get('type') not in (None, resource_type):
                raise EmailProviderError('Tipo de recurso Stalwart inválido')
            safe = {key: item[key] for key in READ_FIELDS if key in item}
            if resource_type == 'domain':
                if not isinstance(safe.get('name'), str):
                    raise EmailProviderError('Domínio Stalwart inválido')
            elif not isinstance(safe.get('emails'), list) or not all(isinstance(x, str) for x in safe['emails']):
                raise EmailProviderError('Endereços Stalwart inválidos')
            for key in ('quota', 'usedQuota'):
                value = safe.get(key)
                if value is not None and (not isinstance(value, int) or isinstance(value, bool) or value < 0):
                    raise EmailProviderError('Métrica Stalwart inválida')
            output.append(safe)
        return output

    def list_dns_records(self, domain):
        """Read only the public DNS records Stalwart exposes for a validated domain."""
        if not isinstance(domain, str) or not DOMAIN.fullmatch(domain.lower()):
            raise ValueError('unsupported domain')
        data = self._get('/api/dns/records/' + domain.lower())
        records = data.get('data')
        if not isinstance(records, list):
            raise EmailProviderError('Formato DNS Stalwart inválido')
        safe = []
        for record in records:
            if not isinstance(record, dict) or set(record) - DNS_FIELDS:
                raise EmailProviderError('Campos DNS inesperados na resposta Stalwart')
            if not all(isinstance(record.get(key), str) for key in DNS_FIELDS):
                raise EmailProviderError('Registo DNS Stalwart inválido')
            if len(record['name']) > 253 or len(record['content']) > 4096:
                raise EmailProviderError('Registo DNS Stalwart inválido')
            safe.append({key: record[key] for key in ('type', 'name', 'content')})
        return safe

    def execute(self, operation, payload):
        # No provider write path is implemented, including for simulated mode.
        if operation not in OPERATIONS:
            raise ValueError('unsupported operation')
        raise EmailProviderError('Operações de escrita Stalwart desativadas')


class _SNIAdapter(HTTPAdapter):
    """Keep certificate and SNI validation on the configured private-IP endpoint."""
    def __init__(self, hostname):
        self.hostname = hostname
        super().__init__(max_retries=0)

    def init_poolmanager(self, connections, maxsize, block=False, **pool_kwargs):
        pool_kwargs.update(server_hostname=self.hostname, assert_hostname=self.hostname)
        self.poolmanager = PoolManager(num_pools=connections, maxsize=maxsize, block=block, **pool_kwargs)

class SimulatedStalwartAdapter(StalwartAdapter):
    """Fixture-only provider; never opens a connection or stores a password."""
    def __init__(self): self.calls=[]; self.fail=False
    def execute(self, operation, payload):
        if operation not in OPERATIONS: raise ValueError('unsupported operation')
        if self.fail: raise EmailProviderError('Simulated provider error')
        self.calls.append((operation, dict(payload)))
        return {'operation':operation, 'accepted':True}


def create_read_adapter():
    """Resolve the host-injected read adapter, falling back to the legacy config."""
    factory=current_app.extensions.get('maily.stalwart.read_factory') if has_app_context() else None
    return factory() if factory is not None else StalwartAdapter()
