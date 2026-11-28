"""Stalwart 1.x JMAP management adapter and HTTP contract fixtures."""
import json
from urllib.parse import urlsplit
import requests
from requests.adapters import HTTPAdapter
from urllib3 import PoolManager
from flask import current_app, has_app_context
from maily.core_adapter import MailyHostUnavailable, core
from maily.domain import DOMAIN, EMAIL
from maily.errors import EmailProviderError

OPERATIONS = frozenset(('create_domain', 'create_account', 'suspend_account', 'reactivate_account', 'delete_account'))
JMAP_READ_ENABLED = True
API_HOSTNAME = 'mx.47flare.com'
ALLOWED_ENDPOINT_HOSTS = frozenset((API_HOSTNAME, '192.168.1.200'))


def canonical_stalwart_endpoint(value):
    """Validate and canonicalize the currently approved Stalwart endpoints.

    This fixed allowlist prevents a plugin setting from selecting arbitrary
    hosts. It does not pin DNS answers or replace the Core egress contract
    required before supporting customer registered servers.
    """
    if value in (None, ''):
        return ''
    if not isinstance(value, str) or value != value.strip() or any(ord(char) < 32 for char in value):
        raise EmailProviderError('Configuração HTTPS inválida')
    if '?' in value or '#' in value:
        raise EmailProviderError('Configuração HTTPS inválida')
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError as exc:
        raise EmailProviderError('Configuração HTTPS inválida') from exc
    hostname = parsed.hostname.lower() if parsed.hostname else ''
    if (parsed.scheme.lower() != 'https' or not hostname or parsed.username is not None
            or parsed.password is not None or parsed.path not in ('', '/')
            or port not in (None, 443) or hostname not in ALLOWED_ENDPOINT_HOSTS):
        raise EmailProviderError('Destino Stalwart não autorizado')
    return 'https://' + hostname

class StalwartAdapter:
    """Read-only adapter for the current JMAP management API.

    Writes remain fail-closed until the new API's account creation and password
    semantics have been exercised in a disposable lab.
    """
    def __init__(self, base_url=None, api_key=None, api_key_id=None, timeout=5, session=None):
        if base_url is None:
            try:
                base_url = core.configuration.get('STALWART_API_URL', '')
            except MailyHostUnavailable:
                base_url = ''
        if api_key is None:
            try:
                api_key = core.configuration.get_secret('STALWART_API_KEY', '')
            except MailyHostUnavailable:
                api_key = ''
        self.base_url = canonical_stalwart_endpoint(base_url)
        self.api_key = api_key or ''
        # API keys are self-identifying Bearer credentials in current Stalwart;
        # keep the old constructor parameter inert for package compatibility.
        self.api_key_id = ''
        self.timeout = timeout
        self.session = session or requests.Session()
        # The configured private IP uses the public certificate hostname.
        if self.base_url:
            self.session.mount('https://', _SNIAdapter(API_HOSTNAME))

    def _request(self, method, path, payload=None, *, include_status=False):
        if not self.base_url or not self.api_key:
            raise EmailProviderError('Fornecedor de email indisponível')
        url = self.base_url + path
        try:
            request = getattr(self.session, method.lower())
            response = request(url, headers={
                'Authorization': 'Bearer ' + self.api_key,
                'Accept': 'application/json',
                **({'Content-Type': 'application/json'} if payload is not None else {}),
            }, json=payload, timeout=self.timeout, verify=True, allow_redirects=False, stream=True)
            if 300 <= response.status_code < 400:
                status_code = response.status_code
                response.close()
                error=EmailProviderError('Redirecionamento rejeitado');error.http_status=status_code
                raise error
            if response.status_code in (401, 403):
                status_code = response.status_code
                response.close()
                error=EmailProviderError('Autenticação ou autorização Stalwart recusada');error.http_status=status_code
                raise error
            if response.status_code != 200:
                status_code = response.status_code
                response.close()
                error=EmailProviderError('Stalwart indisponível');error.http_status=status_code
                raise error
            status_code = response.status_code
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
            error=EmailProviderError('Tempo limite ao consultar Stalwart')
            error.http_status=None
            raise error from exc
        except requests.RequestException as exc:
            error=EmailProviderError('Falha de ligação ao Stalwart')
            error.http_status=None
            raise error from exc
        except (ValueError, TypeError) as exc:
            error=EmailProviderError('Resposta Stalwart inválida')
            error.http_status=locals().get('status_code')
            raise error from exc
        if not isinstance(data, dict):
            raise EmailProviderError('Resposta Stalwart inválida')
        return (data, status_code) if include_status else data

    def _get(self, path):
        return self._request('GET', path)

    def _jmap(self, method_name, arguments):
        """Make one named management call; reject partial or mismatched replies."""
        if (method_name.endswith(('/query', '/get')) and not JMAP_READ_ENABLED):
            raise EmailProviderError('Consultas JMAP desativadas')
        response = self._request('POST', '/jmap/', {
            'using': ['urn:ietf:params:jmap:core', 'urn:stalwart:jmap'],
            'methodCalls': [[method_name, arguments, 'maily']],
        })
        calls = response.get('methodResponses')
        if (isinstance(calls, list) and len(calls) == 1 and
                isinstance(calls[0], list) and len(calls[0]) == 3 and
                calls[0][0] == 'error' and calls[0][2] == 'maily'):
            raise EmailProviderError('Operação JMAP Stalwart recusada')
        if (not isinstance(calls, list) or len(calls) != 1 or
                not isinstance(calls[0], list) or len(calls[0]) != 3 or
                calls[0][0] != method_name or calls[0][2] != 'maily' or
                not isinstance(calls[0][1], dict)):
            raise EmailProviderError('Resposta JMAP Stalwart inválida')
        return calls[0][1]

    def _query_objects(self, object_name, properties, filter_value=None):
        """Query and fetch bounded pages, never silently returning a partial list."""
        prefix = 'x:' + object_name
        position = 0
        result = []
        while True:
            # JMAP query results only include ``total`` when explicitly requested.
            # The inventory pager relies on it to distinguish a final page from
            # a truncated response, so request it instead of treating its
            # protocol-defined omission as malformed data.
            args = {'position': position, 'limit': 100, 'calculateTotal': True}
            if filter_value is not None:
                args['filter'] = filter_value
            query = self._jmap(prefix + '/query', args)
            ids = query.get('ids')
            total = query.get('total')
            if (not isinstance(ids, list) or not all(isinstance(x, str) and x for x in ids)
                    or len(ids) > 100 or type(total) is not int or total < 0):
                raise EmailProviderError('Inventário JMAP Stalwart inválido')
            if not ids:
                if position < total:
                    raise EmailProviderError('Inventário JMAP Stalwart incompleto')
                break
            fetched = self._jmap(prefix + '/get', {'ids': ids, 'properties': properties})
            items = fetched.get('list')
            if not isinstance(items, list) or len(items) != len(ids):
                raise EmailProviderError('Página JMAP Stalwart incompleta')
            result.extend(items)
            position += len(ids)
            if len(result) > 10000:
                raise EmailProviderError('Inventário Stalwart excede o limite')
            if position >= total:
                break
        return result

    def get_session(self):
        """Discover advertised API capabilities and effective service endpoints."""
        data = self._get('/jmap/session')
        capabilities = data.get('capabilities')
        accounts=data.get('accounts')
        account_capability_present=(isinstance(accounts,dict) and any(
            isinstance(account,dict) and isinstance(account.get('accountCapabilities'),dict)
            and 'urn:stalwart:jmap' in account['accountCapabilities']
            for account in accounts.values()))
        if (not isinstance(capabilities, dict)
                or ('urn:stalwart:jmap' not in capabilities and not account_capability_present)):
            raise EmailProviderError('API de gestão JMAP não anunciada pelo servidor')
        return data

    def diagnose_session(self):
        """Return bounded JMAP session metadata without exposing account data."""
        data, status_code = self._request('GET', '/jmap/session', include_status=True)
        global_caps=data.get('capabilities')
        accounts=data.get('accounts')
        global_names=sorted(key for key in global_caps if isinstance(key,str)) if isinstance(global_caps,dict) else []
        account_capability_count=0
        account_capability_types=set()
        account_capability_names=set()
        account_management_advertised=False
        if isinstance(accounts,dict):
            for account in accounts.values():
                account_caps=account.get('accountCapabilities') if isinstance(account,dict) else None
                account_capability_types.add('object' if isinstance(account_caps,dict)
                                             else 'missing' if account_caps is None
                                             else type(account_caps).__name__)
                if isinstance(account_caps,dict):
                    names=[key for key in account_caps if isinstance(key,str)]
                    account_capability_count += len(names)
                    account_capability_names.update(names)
                    account_management_advertised |= 'urn:stalwart:jmap' in names
        top_level_account_caps=data.get('accountCapabilities')
        api_url=data.get('apiUrl')
        valid_api_url=False
        matches_configured_endpoint=False
        if isinstance(api_url,str):
            try:
                parsed=urlsplit(api_url)
                valid_api_url=(parsed.scheme.lower()=='https' and parsed.hostname is not None
                    and parsed.username is None and parsed.password is None
                    and parsed.port in (None,443) and parsed.path in ('/jmap','/jmap/'))
                matches_configured_endpoint=(valid_api_url and parsed.hostname.lower() in ALLOWED_ENDPOINT_HOSTS
                    and self.base_url in ('https://'+parsed.hostname.lower(),))
            except ValueError:
                pass
        return {
            'http_status': status_code,
            'body_type': 'object',
            'root_fields': sorted(key for key in data if key in {
                'apiUrl','downloadUrl','uploadUrl','eventSourceUrl','accounts',
                'capabilities','primaryAccounts','username','state','accountCapabilities'}),
            'global_capabilities_type': 'object' if isinstance(global_caps,dict) else type(global_caps).__name__,
            'global_capability_names': global_names,
            'management_global': 'urn:stalwart:jmap' in global_names,
            'accounts_type': 'object' if isinstance(accounts,dict) else type(accounts).__name__,
            'account_count': len(accounts) if isinstance(accounts,dict) else 0,
            'account_capabilities_types': sorted(account_capability_types),
            'account_capability_entries': account_capability_count,
            'account_capability_names': sorted(account_capability_names),
            'management_in_account_capabilities': account_management_advertised,
            'management_available': ('urn:stalwart:jmap' in global_names or account_management_advertised),
            'top_level_account_capabilities_type': ('object' if isinstance(top_level_account_caps,dict)
                else 'missing' if top_level_account_caps is None else type(top_level_account_caps).__name__),
            'api_url_present': isinstance(api_url,str) and bool(api_url),
            'api_url_valid': valid_api_url,
            'api_url_matches_configured_endpoint': matches_configured_endpoint,
        }

    def health(self):
        """Check the documented HTTP readiness status; the body is unspecified."""
        if not self.base_url:
            raise EmailProviderError('Fornecedor de email indisponível')
        try:
            response = self.session.get(self.base_url + '/healthz/ready',
                headers={'Accept': 'text/plain'}, timeout=self.timeout,
                verify=True, allow_redirects=False, stream=True)
            try:
                if 300 <= response.status_code < 400:
                    raise EmailProviderError('Redirecionamento rejeitado')
                return {'ready': response.status_code == 200}
            finally:
                response.close()
        except EmailProviderError:
            raise
        except requests.Timeout as exc:
            raise EmailProviderError('Tempo limite ao consultar Stalwart') from exc
        except requests.RequestException as exc:
            raise EmailProviderError('Falha de ligação ao Stalwart') from exc

    def capabilities(self):
        """Return global and account-advertised capability names, without account IDs."""
        session = self.get_session()
        names={key for key in session['capabilities'] if isinstance(key,str)}
        for account in session.get('accounts',{}).values():
            account_caps=account.get('accountCapabilities') if isinstance(account,dict) else None
            if isinstance(account_caps,dict):
                names.update(key for key in account_caps if isinstance(key,str))
        return sorted(names)

    def list_principals(self, resource_type):
        if resource_type not in ('domain', 'individual'):
            raise ValueError('unsupported resource type')
        if resource_type == 'domain':
            raw_items = self._query_objects('Domain', ['name', 'enable', 'description', 'dnsZoneFile'])
            return [self._domain_projection(item) for item in raw_items]
        else:
            domains = {item.get('id'): item.get('name') for item in self._query_objects(
                'Domain', ['name']) if isinstance(item, dict)}
            raw_items = self._query_objects('Account', [
                '@type', 'name', 'emailAddress', 'domainId', 'aliases', 'quotas', 'usedDiskQuota', 'permissions'
            ])
            return [self._account_projection(item, domains) for item in raw_items
                    if isinstance(item, dict) and item.get('@type') == 'User']

    def read_only_inventory(self):
        """Bounded privacy-conscious inventory; only read JMAP methods are used."""
        # Do not attempt configuration-object queries unless the session has
        # advertised the management API for this credential.
        capabilities = self.capabilities()
        domains = self.list_principals('domain')
        accounts = self.list_principals('individual')
        return {
            "domains": domains,
            "accounts": accounts,
            "counts": {"domains": len(domains), "accounts": len(accounts)},
            "capabilities": capabilities,
        }

    def list_mailing_lists(self, domain_id=None, include_recipients=False):
        """List free-edition MailingList objects, omitting members by default."""
        if domain_id is not None and (not isinstance(domain_id, str) or not domain_id):
            raise ValueError('unsupported domain id')
        if type(include_recipients) is not bool:
            raise ValueError('unsupported recipients option')
        properties = ['name', 'emailAddress', 'domainId', 'description', 'aliases']
        if include_recipients:
            properties.append('recipients')
        raw_items = self._query_objects('MailingList', properties)
        result=[]
        for item in raw_items:
            if not isinstance(item, dict) or item.get('@type') not in (None, 'MailingList'):
                raise EmailProviderError('Lista Stalwart inválida')
            if domain_id is not None and item.get('domainId') != domain_id:
                continue
            result.append(self._mailing_list_projection(item, include_recipients))
        return result

    def preflight_domain_resources(self, domain):
        """Count every visible JMAP reference to a proposed lab domain.

        The result is deliberately aggregate-only; no account/list addresses or
        opaque IDs leave the adapter. ``complete`` is false if an alias shape
        cannot be interpreted safely, so callers must not treat that as free.
        """
        if not isinstance(domain, str) or not DOMAIN.fullmatch(domain.lower()):
            raise ValueError('unsupported domain')
        target = domain.casefold()
        domain_rows = self._query_objects('Domain', ['name', 'aliases'])
        domains_by_id = {item.get('id'): item.get('name') for item in domain_rows
                         if isinstance(item, dict) and isinstance(item.get('id'), str)
                         and isinstance(item.get('name'), str)}
        matching_domains = [item for item in domain_rows
                            if isinstance(item, dict)
                            and str(item.get('name', '')).casefold() == target]
        domain_ids = {item.get('id') for item in matching_domains
                      if isinstance(item.get('id'), str)}

        def aliases(value):
            if value is None or value == {} or value == []:
                return [], True
            if isinstance(value, dict):
                entries = list(value.values())
            elif isinstance(value, list):
                entries = value
            else:
                return [], False
            found, complete = [], True
            for entry in entries:
                if isinstance(entry, str):
                    if EMAIL.fullmatch(entry) or DOMAIN.fullmatch(entry):
                        found.append(entry.casefold())
                    else:
                        complete = False
                elif isinstance(entry, dict):
                    name, domain_id = entry.get('name'), entry.get('domainId')
                    alias_domain = domains_by_id.get(domain_id)
                    if isinstance(name, str) and isinstance(alias_domain, str):
                        found.append((name + '@' + alias_domain).casefold())
                    elif isinstance(name, str) and '@' in name:
                        found.append(name.casefold())
                    else:
                        complete = False
                else:
                    complete = False
            return found, complete

        account_rows = self._query_objects('Account', [
            '@type', 'emailAddress', 'domainId', 'aliases'])
        primary_mailboxes = 0
        mailbox_addresses = set()
        mailbox_aliases = 0
        aliases_complete = True
        for item in account_rows:
            if not isinstance(item, dict) or item.get('@type') != 'User':
                aliases_complete = False
                continue
            address = item.get('emailAddress')
            if not isinstance(address, str) or not EMAIL.fullmatch(address):
                aliases_complete = False
                continue
            primary = address.casefold()
            if primary.endswith('@' + target):
                primary_mailboxes += 1
                mailbox_addresses.add(primary)
            values, known = aliases(item.get('aliases'))
            aliases_complete = aliases_complete and known
            matching_aliases = {value for value in values
                                if '@' in value and value.endswith('@' + target)}
            mailbox_aliases += len(matching_aliases)
            mailbox_addresses.update(matching_aliases)

        list_rows = self._query_objects('MailingList',
                                        ['emailAddress', 'domainId', 'aliases'])
        mailing_list_references = 0
        for item in list_rows:
            if not isinstance(item, dict):
                aliases_complete = False
                continue
            address = item.get('emailAddress')
            direct_match = (isinstance(address, str)
                            and address.casefold().endswith('@' + target))
            list_aliases, known = aliases(item.get('aliases'))
            aliases_complete = aliases_complete and known
            alias_match = any(value == target or value.endswith('@' + target)
                              for value in list_aliases)
            if direct_match or item.get('domainId') in domain_ids or alias_match:
                mailing_list_references += 1

        domain_alias_references = 0
        for item in domain_rows:
            if not isinstance(item, dict):
                aliases_complete = False
                continue
            values, known = aliases(item.get('aliases'))
            aliases_complete = aliases_complete and known
            domain_alias_references += sum(
                value == target or value.endswith('@' + target) for value in values)

        return {
            'domain_principals': len(matching_domains),
            'primary_mailboxes': primary_mailboxes,
            'mailbox_addresses': len(mailbox_addresses),
            'mailbox_aliases': mailbox_aliases,
            'mailing_list_references': mailing_list_references,
            'domain_alias_references': domain_alias_references,
            'complete': aliases_complete,
        }

    def list_dkim_signatures(self, domain_id):
        """Read DKIM selectors and public material; never request a private key."""
        if not isinstance(domain_id, str) or not domain_id or len(domain_id) > 256:
            raise ValueError('unsupported DKIM domain id')
        items = self._query_objects('DkimSignature', [
            '@type', 'domainId', 'selector', 'publicKey', 'stage',
            'createdAt', 'nextTransitionAt',
        ], {'domainId': domain_id})
        result = []
        for item in items:
            if not isinstance(item, dict) or item.get('domainId') != domain_id:
                raise EmailProviderError('Associação DKIM Stalwart inválida')
            projected = self._dkim_projection(item)
            if projected is not None:
                result.append(projected)
        return result

    @staticmethod
    def _dkim_projection(item):
        selector = item.get('selector')
        signature_type = item.get('@type')
        if (not isinstance(item.get('id'), str) or not item['id']
                or not isinstance(item.get('domainId'), str)
                or not isinstance(selector, str) or not selector or len(selector) > 63
                or any(not (char.isalnum() or char in '-_') for char in selector)
                or not isinstance(signature_type, str) or len(signature_type) > 80):
            raise EmailProviderError('Assinatura DKIM Stalwart inválida')
        projected = {
            'id': item['id'], 'domainId': item['domainId'],
            'selector': selector, '@type': signature_type,
        }
        public_key = item.get('publicKey')
        if isinstance(public_key, str) and len(public_key) <= 4096:
            projected['publicKey'] = public_key
        stage = item.get('stage')
        if stage in ('active', 'pending', 'retiring', 'retired'):
            projected['stage'] = stage
        for name in ('createdAt', 'nextTransitionAt'):
            value = item.get(name)
            if isinstance(value, str) and len(value) <= 64:
                projected[name] = value
        # Private keys, unknown configuration fields and server response extras
        # are intentionally not copied into this public projection.
        return projected

    def read_mailing_list(self, remote_id):
        """Fetch one list's members only for an explicitly authorized admin workflow."""
        if not isinstance(remote_id, str) or not remote_id or len(remote_id) > 256:
            raise ValueError('unsupported mailing list id')
        response = self._jmap('x:MailingList/get', {
            'ids': [remote_id],
            'properties': ['name', 'emailAddress', 'domainId', 'description', 'aliases', 'recipients'],
        })
        values = response.get('list')
        if not isinstance(values, list) or len(values) > 1:
            raise EmailProviderError('Resposta de lista Stalwart inválida')
        if not values:
            return None
        item = values[0]
        if not isinstance(item, dict) or item.get('id') != remote_id:
            raise EmailProviderError('Identidade da lista Stalwart inválida')
        return self._mailing_list_projection(item, include_recipients=True)

    @staticmethod
    def _mailing_list_projection(item, include_recipients=False):
        if (not isinstance(item, dict) or item.get('@type') not in (None, 'MailingList')
                or not isinstance(item.get('id'), str) or not item['id']
                or not isinstance(item.get('name'), str)
                or not isinstance(item.get('emailAddress'), str)
                or not isinstance(item.get('domainId'), str)):
            raise EmailProviderError('Lista Stalwart inválida')
        projected = {
            'id': item['id'], 'name': item['name'],
            'emailAddress': item['emailAddress'], 'domainId': item['domainId'],
            **({'description': item['description']} if isinstance(item.get('description'), str) else {}),
        }
        if include_recipients:
            recipients = item.get('recipients')
            if not isinstance(recipients, (dict, list, set, tuple)):
                raise EmailProviderError('Destinatários da lista Stalwart inválidos')
            if isinstance(recipients, dict) and any(value is not True for value in recipients.values()):
                raise EmailProviderError('Destinatários da lista Stalwart inválidos')
            values = recipients.keys() if isinstance(recipients, dict) else recipients
            if not all(isinstance(value, str) and EMAIL.fullmatch(value) for value in values):
                raise EmailProviderError('Destinatários da lista Stalwart inválidos')
            projected['recipients'] = sorted(values, key=str.casefold)
        return projected

    @staticmethod
    def _domain_projection(item):
        if not isinstance(item, dict) or not isinstance(item.get('id'), str) or not isinstance(item.get('name'), str):
            raise EmailProviderError('Domínio Stalwart inválido')
        return {'id': item['id'], 'type': 'domain', 'name': item['name'],
                **({'enable': item['enable']} if type(item.get('enable')) is bool else {}),
                **({'dnsZoneFile': item['dnsZoneFile']} if isinstance(item.get('dnsZoneFile'), str) else {})}

    @staticmethod
    def _account_projection(item, domains):
        if (not isinstance(item.get('id'), str) or not isinstance(item.get('emailAddress'), str)
                or not isinstance(item.get('quotas', {}), dict)
                or not isinstance(item.get('permissions', {}), dict)):
            raise EmailProviderError('Conta Stalwart inválida')
        emails = [item['emailAddress']]
        aliases = item.get('aliases', [])
        if isinstance(aliases, (list, dict)):
            values = aliases.values() if isinstance(aliases, dict) else aliases
            for alias in values:
                if not isinstance(alias, dict) or alias.get('enable', True) is not True:
                    continue
                local, domain_id = alias.get('name'), alias.get('domainId')
                domain = domains.get(domain_id)
                if isinstance(local, str) and isinstance(domain, str):
                    emails.append(local + '@' + domain)
        quota = item.get('quotas', {}).get('maxDiskQuota')
        used = item.get('usedDiskQuota')
        for value in (quota, used):
            if value is not None and (type(value) is not int or value < 0):
                raise EmailProviderError('Quota Stalwart inválida')
        perms = item.get('permissions', {})
        disabled = perms.get('disabledPermissions', {})
        enabled = perms.get('enabledPermissions', {})
        if not isinstance(disabled, dict) or not isinstance(enabled, dict):
            raise EmailProviderError('Permissões Stalwart inválidas')
        required = ('authenticate', 'emailReceive', 'emailSend')
        mode = perms.get('@type', 'Inherit')
        if mode not in ('Inherit', 'Merge', 'Replace'):
            raise EmailProviderError('Permissões Stalwart inválidas')
        blocked = {name: disabled.get(name) is True for name in required}
        if mode == 'Replace':
            blocked = {name: blocked[name] or enabled.get(name) is not True for name in required}
        # Stalwart accounts do not have an enabled flag. Its documented
        # suspension mechanism is to disable ``authenticate``; disabling
        # send/receive alone only restricts mail flow and must not be called
        # suspension. Inherited permissions do not prove an active state.
        suspension_state = (
            'suspended' if blocked['authenticate'] else
            'restricted' if blocked['emailReceive'] or blocked['emailSend'] else
            'active' if mode == 'Replace' else
            'not_determined'
        )
        return {'id': item['id'], 'type': 'individual', 'name': item['emailAddress'],
                'emails': sorted(set(emails)), 'quota': quota, 'usedQuota': used,
                'suspended': suspension_state == 'suspended',
                'suspension_state': suspension_state}

    def list_dns_records(self, domain):
        """Read only the public DNS records Stalwart exposes for a validated domain."""
        if not isinstance(domain, str) or not DOMAIN.fullmatch(domain.lower()):
            raise ValueError('unsupported domain')
        matches = [item for item in self._query_objects('Domain', ['name', 'dnsZoneFile'])
                   if isinstance(item, dict) and item.get('name', '').lower() == domain.lower()]
        if (len(matches) != 1 or not isinstance(matches[0].get('dnsZoneFile'), str)
                or len(matches[0]['dnsZoneFile']) > 128 * 1024):
            raise EmailProviderError('Zona DNS indisponível para este domínio')
        # The API provides a DNS zone text, not normalized records. Avoid
        # pretending the text is a verified live DNS answer.
        return [{'type': 'ZONE', 'name': domain.lower(), 'content': matches[0]['dnsZoneFile']}]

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
