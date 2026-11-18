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
import uuid
from urllib.parse import quote, unquote
import requests
from flask import current_app, has_app_context
from maily.adapters.stalwart import StalwartAdapter, DOMAIN, EMAIL
from maily.domain import MAX_QUOTA
from maily.errors import EmailProviderError

OPERATIONAL_WRITES_ENABLED = False
TEST_WRITE_AUTHORIZED = False
TEST_WRITE_SCOPE = {}
# The 0.15.5 endpoint resolves a name at mutation time and does not expose a
# verified conditional ID precondition. Keep real credential PATCHes closed.
C4_ATOMIC_ID_PRECONDITION_VERIFIED = False

JMAP_WRITE_ENABLED = False
JMAP_CREATE_ENABLED = False
JMAP_UPDATE_ENABLED = False
JMAP_DELETE_ENABLED = False
JMAP_CAPABILITIES = ('urn:ietf:params:jmap:core', 'urn:stalwart:jmap')


def jmap_operation_enabled(kind):
    """Require both operator gates and the specific mutation capability."""
    action_gates = {
        'create': JMAP_CREATE_ENABLED,
        'update': JMAP_UPDATE_ENABLED,
        'delete': JMAP_DELETE_ENABLED,
    }
    if kind not in action_gates:
        return False
    return bool(OPERATIONAL_WRITES_ENABLED and JMAP_WRITE_ENABLED and action_gates[kind])


def all_jmap_operations_enabled():
    return all(jmap_operation_enabled(kind) for kind in ('create', 'update', 'delete'))


def _scoped_jmap_write_authorized(action, domain, mailbox_remote_id=None):
    """Check the per-request Core grant; global runtime flags stay closed."""
    if action not in {
        'domain.create', 'mailbox.create', 'mailbox.quota', 'mailbox.password',
        'mailbox.suspend', 'mailbox.reactivate', 'mailbox.delete',
        'alias.create', 'alias.delete',
    }:
        return False
    try:
        from maily.services.core_write_authorization import request_write_authorized
        return request_write_authorized(action, domain=domain,
                                        mailbox_remote_id=mailbox_remote_id)
    except (ImportError, RuntimeError):
        return False


def scoped_jmap_operation_enabled(action, domain, mailbox_remote_id=None):
    """M6.3's exact action gate, independent of the permanently closed globals."""
    return _scoped_jmap_write_authorized(action, domain, mailbox_remote_id)


class JmapWriteAdapter(StalwartAdapter):
    """JMAP 1.x administrative workflows; network writes stay fail-closed.

    Operations use the documented JMAP object model and opaque IDs. The
    independent write gate remains false until an isolated current-version
    server has validated these workflows.
    """
    def set_object(self, object_name, create=None, update=None, destroy=None, *,
                   _allow_account=False, _allow_mailing_list=False,
                   _write_action=None, _write_domain=None):
        if has_app_context() and current_app.testing and isinstance(self.session, requests.Session):
            raise EmailProviderError('Transporte JMAP real desativado em testes')
        if object_name not in ('Domain', 'Account', 'MailingList'):
            raise ValueError('unsupported JMAP object')
        mutations = sum(value is not None for value in (create, update, destroy))
        if mutations != 1:
            raise ValueError('exactly one JMAP mutation type is required')
        kind = 'create' if create is not None else 'update' if update is not None else 'delete'
        if has_app_context() and not current_app.testing:
            target_id = (next(iter(update)) if update is not None and len(update) == 1
                         else destroy[0] if destroy is not None and len(destroy) == 1
                         else None)
            if (not _scoped_jmap_write_authorized(
                    _write_action, _write_domain, target_id)
                    or not self._scoped_payload_matches(
                        _write_action, object_name, _write_domain,
                        create=create, update=update, destroy=destroy)):
                raise EmailProviderError('Escrita JMAP fora do âmbito autorizado')
        elif not (JMAP_WRITE_ENABLED and OPERATIONAL_WRITES_ENABLED
                  and jmap_operation_enabled(kind)):
            raise EmailProviderError('Escritas JMAP reais desativadas')
        args = {}
        if create is not None:
            args['create'] = create
        if update is not None:
            args['update'] = update
        if destroy is not None:
            args['destroy'] = destroy
        if (not args or (create is not None and not isinstance(create, dict))
                or (update is not None and not isinstance(update, dict))
                or (destroy is not None and (not isinstance(destroy, list)
                    or not all(self._opaque_id(value) for value in destroy)))):
            raise ValueError('invalid JMAP set arguments')
        # Do not allow account privilege/credential changes through a generic
        # update call. Dedicated, journal-backed workflows are still required.
        if object_name == 'Account' and (create is not None or update is not None) and not _allow_account:
            raise EmailProviderError('Fluxo de conta JMAP ainda não validado')
        if object_name == 'MailingList' and not _allow_mailing_list:
            raise EmailProviderError('Fluxo de listas JMAP ainda não validado')
        try:
            result = self._jmap('x:' + object_name + '/set', args)
        except EmailProviderError:
            raise WriteUncertain() from None
        for key in ('created', 'updated', 'notCreated', 'notUpdated', 'notDestroyed'):
            if key in result and not isinstance(result[key], dict):
                raise WriteUncertain('Resposta JMAP de escrita inválida')
        if 'destroyed' in result and (not isinstance(result['destroyed'], list)
                or not all(self._opaque_id(value) for value in result['destroyed'])):
            raise WriteUncertain('Resposta JMAP de escrita inválida')
        if any(result.get('not' + key[0].upper() + key[1:]) for key in ('created', 'updated', 'destroyed')):
            raise EmailProviderError('Operação JMAP recusada')
        return result

    def _scoped_payload_matches(self, action, object_name, domain, *,
                                create=None, update=None, destroy=None):
        """Bind each lab grant to its one object kind and property path."""
        if not isinstance(domain, str) or not DOMAIN.fullmatch(domain):
            return False

        def domain_id_for_name(name):
            matches = [item.get('id') for item in self._query_objects('Domain', ['name'])
                       if isinstance(item, dict)
                       and str(item.get('name', '')).casefold() == name.casefold()
                       and self._opaque_id(item.get('id'))]
            return matches[0] if len(matches) == 1 else None

        if action == 'domain.create':
            return (object_name == 'Domain' and isinstance(create, dict)
                    and len(create) == 1 and update is None and destroy is None
                    and next(iter(create.values()), None) == {'name': domain})
        if action == 'mailbox.create':
            if object_name != 'Account' or not isinstance(create, dict) or len(create) != 1:
                return False
            fields = next(iter(create.values()), None)
            if not isinstance(fields, dict):
                return False
            expected_domain_id = domain_id_for_name(domain)
            allowed = {'@type', 'name', 'domainId', 'roles', 'permissions',
                       'quotas', 'aliases', 'credentials'}
            credentials = fields.get('credentials')
            credentials_valid = (credentials == {} or (
                isinstance(credentials, dict) and set(credentials) == {'0'}
                and isinstance(credentials.get('0'), dict)
                and credentials['0'].get('@type') == 'Password'
                and isinstance(credentials['0'].get('secret'), str)
                and set(credentials['0']) == {'@type', 'secret'}))
            quota = fields.get('quotas')
            return (update is None and destroy is None and set(fields) == allowed
                    and fields.get('@type') == 'User'
                    and fields.get('name') == 'maily-test'
                    and expected_domain_id is not None
                    and fields.get('domainId') == expected_domain_id
                    and fields.get('roles') == {'@type': 'User'}
                    and fields.get('permissions') == {'@type': 'Inherit'}
                    and isinstance(quota, dict) and set(quota) == {'maxDiskQuota'}
                    and type(quota.get('maxDiskQuota')) is int
                    and 0 < quota['maxDiskQuota'] <= MAX_QUOTA
                    and fields.get('aliases') == {}
                    and credentials_valid)
        if object_name != 'Account' or create is not None:
            return False
        if action == 'mailbox.delete':
            return (update is None and isinstance(destroy, list)
                    and len(destroy) == 1)
        if destroy is not None or not isinstance(update, dict) or len(update) != 1:
            return False
        patch = next(iter(update.values()), None)
        if not isinstance(patch, dict) or not patch:
            return False
        if action == 'mailbox.quota':
            value = patch.get('quotas/maxDiskQuota')
            return len(patch) == 1 and type(value) is int and 0 < value <= MAX_QUOTA
        if action == 'mailbox.password':
            value = patch.get('credentials/0/secret')
            return len(patch) == 1 and isinstance(value, str) and bool(value)
        if action in ('mailbox.suspend', 'mailbox.reactivate'):
            desired = action == 'mailbox.suspend'
            allowed = {'authenticate', 'emailReceive', 'emailSend'}
            direct = {key.removeprefix('permissions/disabledPermissions/'): value
                      for key, value in patch.items()
                      if key.startswith('permissions/disabledPermissions/')}
            if direct:
                return (len(direct) == len(patch) and set(direct).issubset(allowed)
                        and all(value is True if desired else value is None
                                for value in direct.values()))
            permissions = patch.get('permissions')
            disabled = permissions.get('disabledPermissions') if isinstance(permissions, dict) else None
            return (desired and len(patch) == 1 and isinstance(permissions, dict)
                    and set(permissions) == {'@type', 'enabledPermissions', 'disabledPermissions'}
                    and permissions.get('@type') == 'Merge'
                    and permissions.get('enabledPermissions') == {}
                    and isinstance(disabled, dict) and set(disabled) == allowed
                    and all(value is True for value in disabled.values()))
        if action in ('alias.create', 'alias.delete'):
            if len(patch) != 1 or not next(iter(patch)).startswith('aliases/'):
                return False
            value = next(iter(patch.values()))
            expected_domain_id = domain_id_for_name(domain)
            if expected_domain_id is None:
                return False
            if action == 'alias.delete':
                if value is not None:
                    return False
                alias_index = next(iter(patch)).split('/', 1)[1]
                remote_id = next(iter(update))
                raw = self._account_raw(remote_id)
                aliases = raw.get('aliases', {}) if isinstance(raw, dict) else None
                if isinstance(aliases, list):
                    aliases = {str(index): item for index, item in enumerate(aliases)}
                return (isinstance(aliases, dict)
                        and isinstance(aliases.get(alias_index), dict)
                        and aliases[alias_index].get('name') == 'maily-test-alias'
                        and aliases[alias_index].get('domainId') == expected_domain_id)
            return (isinstance(value, dict) and set(value) == {'name', 'domainId'}
                    and value.get('name') == 'maily-test-alias'
                    and value.get('domainId') == expected_domain_id)
        return False

    @staticmethod
    def _opaque_id(value):
        return isinstance(value, str) and 1 <= len(value) <= 256 and not any(ord(ch) < 32 for ch in value)

    @staticmethod
    def _domain(value):
        if not isinstance(value, str) or not DOMAIN.fullmatch(value):
            raise ValueError('invalid domain')
        return value

    @staticmethod
    def _address(value):
        if not isinstance(value, str) or not EMAIL.fullmatch(value) or not DOMAIN.fullmatch(value.rsplit('@', 1)[1]):
            raise ValueError('invalid address')
        return value

    def _creation_result(self, object_name, creation_id, fields, *, write_domain=None):
        """Create through JMAP and require the response to bind our creation id."""
        result = self.set_object(object_name, create={creation_id: fields},
                                 _allow_account=(object_name == 'Account'),
                                 _allow_mailing_list=(object_name == 'MailingList'),
                                 _write_action=('domain.create' if object_name == 'Domain'
                                                else 'mailbox.create' if object_name == 'Account'
                                                else None),
                                 _write_domain=write_domain)
        created = result.get('created', {}).get(creation_id)
        if not isinstance(created, dict) or not self._opaque_id(created.get('id')):
            raise WriteUncertain()
        return created['id']

    def create_domain(self, domain):
        name = self._domain(domain)
        if any(item.get('name', '').casefold() == name.casefold()
               for item in self.list_principals('domain')):
            raise EmailProviderError('Domínio já existe')
        creation_id = 'maily-' + uuid.uuid4().hex
        remote_id = self._creation_result('Domain', creation_id, {'name': name}, write_domain=name)
        try:
            matches = [item for item in self.list_principals('domain')
                       if item.get('id') == remote_id and item.get('name', '').casefold() == name.casefold()]
        except EmailProviderError:
            raise WriteUncertain(remote_id=remote_id) from None
        if len(matches) != 1:
            raise WriteUncertain(remote_id=remote_id)
        return {'id': remote_id, 'name': name, 'state': 'confirmed'}

    def create_individual(self, address, quota, password=None):
        address = self._address(address)
        if type(quota) is not int or quota <= 0:
            raise ValueError('invalid quota')
        if password is not None and (not isinstance(password, str) or not password or len(password) > 1024):
            raise ValueError('invalid credential')
        local, domain_name = address.rsplit('@', 1)
        domains = self._query_objects('Domain', ['name'])
        domain_ids = [item['id'] for item in domains
                      if isinstance(item, dict) and item.get('name', '').casefold() == domain_name.casefold()
                      and self._opaque_id(item.get('id'))]
        if len(domain_ids) != 1:
            raise EmailProviderError('Domínio Stalwart não confirmado')
        existing = [item for item in self.list_principals('individual')
                    if address.casefold() in {email.casefold() for email in item.get('emails', [])}]
        if existing:
            raise EmailProviderError('Endereço já existe')
        fields = {
            '@type': 'User', 'name': local, 'domainId': domain_ids[0],
            'roles': {'@type': 'User'}, 'permissions': {'@type': 'Inherit'},
            'quotas': {'maxDiskQuota': quota}, 'aliases': {},
            'credentials': {'0': {'@type': 'Password', 'secret': password}} if password is not None else {},
        }
        creation_id = 'maily-' + uuid.uuid4().hex
        remote_id = self._creation_result('Account', creation_id, fields, write_domain=domain_name)
        try:
            observed = self.read_individual_identity(address)
        except EmailProviderError:
            raise WriteUncertain(remote_id=remote_id) from None
        if (not isinstance(observed, dict) or observed.get('id') != remote_id
                or observed.get('type') != 'individual' or observed.get('quota') != quota
                or address.casefold() not in {email.casefold() for email in observed.get('emails', [])}):
            raise WriteUncertain(remote_id=remote_id)
        return {'id': remote_id, 'state': 'confirmed', 'credential_state': 'not_configured'}

    def set_quota(self, address, remote_id, quota):
        address = self._address(address)
        if not self._opaque_id(remote_id) or type(quota) is not int or quota <= 0:
            raise ValueError('invalid input')
        observed = self.read_individual_identity(address)
        if not isinstance(observed, dict) or observed.get('id') != remote_id:
            raise EmailProviderError('Identidade do recurso não confirmada')
        if observed.get('usedQuota') is not None and quota < observed['usedQuota']:
            raise EmailProviderError('Quota inferior à utilização observada')
        result = self.set_object('Account', update={remote_id: {'quotas/maxDiskQuota': quota}},
                                 _allow_account=True, _write_action='mailbox.quota',
                                 _write_domain=address.rsplit('@', 1)[1])
        if remote_id not in result.get('updated', {}):
            raise WriteUncertain(remote_id=remote_id)
        observed = self.read_individual_identity(address)
        if not isinstance(observed, dict) or observed.get('id') != remote_id or observed.get('quota') != quota:
            raise WriteUncertain(remote_id=remote_id)
        return {'id': remote_id, 'state': 'confirmed'}

    def set_account_password_jmap(self, remote_id, password, *, domain):
        if not self._opaque_id(remote_id) or not isinstance(password, str) or not password or len(password) > 1024:
            raise ValueError('invalid credential')
        result = self.set_object('Account', update={remote_id: {'credentials/0/secret': password}},
                                 _allow_account=True, _write_action='mailbox.password',
                                 _write_domain=domain)
        if remote_id not in result.get('updated', {}):
            raise WriteUncertain(remote_id=remote_id)
        return {'id': remote_id, 'state': 'confirmed'}

    def _account_raw(self, remote_id):
        if not self._opaque_id(remote_id):
            raise ValueError('invalid remote id')
        response = self._jmap('x:Account/get', {
            'ids': [remote_id], 'properties': ['@type', 'emailAddress', 'domainId', 'aliases', 'usedDiskQuota', 'permissions']
        })
        values = response.get('list')
        if not isinstance(values, list) or len(values) != 1 or not isinstance(values[0], dict) or values[0].get('id') != remote_id:
            raise EmailProviderError('Conta Stalwart não confirmada')
        return values[0]

    def account_suspension_matches(self, remote_id, suspended):
        """Verify Maily's explicit account suspension overrides after a write."""
        if type(suspended) is not bool:
            raise ValueError('invalid suspension state')
        raw = self._account_raw(remote_id)
        permissions = raw.get('permissions', {})
        if not isinstance(permissions, dict) or permissions.get('@type', 'Inherit') not in ('Inherit', 'Merge', 'Replace'):
            raise EmailProviderError('Permissões Stalwart inválidas')
        disabled = permissions.get('disabledPermissions', {})
        if not isinstance(disabled, dict):
            raise EmailProviderError('Permissões Stalwart inválidas')
        required = ('authenticate', 'emailReceive', 'emailSend')
        blocked = [disabled.get(name) is True for name in required]
        return all(blocked) if suspended else not any(blocked)

    def change_alias(self, address, remote_id, alias, add=True):
        address, alias = self._address(address), self._address(alias)
        if address.casefold() == alias.casefold() or type(add) is not bool:
            raise ValueError('invalid alias operation')
        owner = self.read_individual_identity(address)
        if not isinstance(owner, dict) or owner.get('id') != remote_id:
            raise EmailProviderError('Identidade do recurso não confirmada')
        principals = self.list_principals('individual')
        alias_owners = [item for item in principals
                        if alias.casefold() in {email.casefold() for email in item.get('emails', [])}]
        raw = self._account_raw(remote_id)
        aliases = raw.get('aliases', {})
        if isinstance(aliases, list):
            aliases = {str(index): item for index, item in enumerate(aliases)}
        if not isinstance(aliases, dict):
            raise EmailProviderError('Aliases Stalwart inválidos')
        domains = self._query_objects('Domain', ['name'])
        domain_ids = {item.get('name', '').casefold(): item.get('id') for item in domains if isinstance(item, dict)}
        alias_local, alias_domain = alias.rsplit('@', 1)
        alias_domain_id = domain_ids.get(alias_domain.casefold())
        if not self._opaque_id(alias_domain_id):
            raise EmailProviderError('Domínio do alias não confirmado')
        index = next((key for key, item in aliases.items()
                      if isinstance(item, dict) and item.get('name', '').casefold() == alias_local.casefold()
                      and item.get('domainId') == alias_domain_id), None)
        if add:
            if alias_owners:
                raise EmailProviderError('Endereço já existe')
            if index is not None:
                raise EmailProviderError('Alias já existe')
            index = str(max([int(key) for key in aliases if str(key).isdigit()] + [-1]) + 1)
            value = {'name': alias_local, 'domainId': alias_domain_id}
        else:
            if len(alias_owners) != 1 or alias_owners[0].get('id') != remote_id or index is None:
                raise EmailProviderError('Identidade do alias não confirmada')
            value = None
        result = self.set_object('Account', update={remote_id: {'aliases/' + index: value}},
                                 _allow_account=True,
                                 _write_action='alias.create' if add else 'alias.delete',
                                 _write_domain=alias_domain)
        if remote_id not in result.get('updated', {}):
            raise WriteUncertain(remote_id=remote_id)
        try:
            observed = self.read_individual_identity(address)
        except EmailProviderError:
            raise WriteUncertain(remote_id=remote_id) from None
        present = isinstance(observed, dict) and alias.casefold() in {email.casefold() for email in observed.get('emails', [])}
        if present != add:
            raise WriteUncertain(remote_id=remote_id)
        return {'id': remote_id, 'state': 'confirmed'}

    def set_account_suspended(self, address, remote_id, suspended):
        address = self._address(address)
        if type(suspended) is not bool:
            raise ValueError('invalid suspension state')
        observed = self.read_individual_identity(address)
        if not isinstance(observed, dict) or observed.get('id') != remote_id:
            raise EmailProviderError('Identidade do recurso não confirmada')
        raw = self._account_raw(remote_id)
        permissions = raw.get('permissions', {})
        if not isinstance(permissions, dict):
            raise EmailProviderError('Permissões Stalwart inválidas')
        mode = permissions.get('@type', 'Inherit')
        if mode not in ('Inherit', 'Merge', 'Replace'):
            raise EmailProviderError('Permissões Stalwart inválidas')
        required = ('authenticate', 'emailReceive', 'emailSend')
        if suspended and mode == 'Inherit':
            patch = {'permissions': {
                '@type': 'Merge', 'enabledPermissions': {},
                'disabledPermissions': {permission: True for permission in required},
            }}
        elif suspended:
            patch = {f'permissions/disabledPermissions/{permission}': True for permission in required}
        else:
            disabled = permissions.get('disabledPermissions', {})
            if not isinstance(disabled, dict):
                raise EmailProviderError('Permissões Stalwart inválidas')
            patch = {f'permissions/disabledPermissions/{permission}': None
                     for permission in required if disabled.get(permission) is True}
            if not patch:
                return {'id': remote_id, 'state': 'confirmed'}
        result = self.set_object('Account', update={remote_id: patch}, _allow_account=True,
                                 _write_action='mailbox.suspend' if suspended
                                 else 'mailbox.reactivate',
                                 _write_domain=address.rsplit('@', 1)[1])
        if remote_id not in result.get('updated', {}):
            raise WriteUncertain(remote_id=remote_id)
        try:
            observed = self.read_individual_identity(address)
            permissions_match = self.account_suspension_matches(remote_id, suspended)
        except EmailProviderError:
            raise WriteUncertain(remote_id=remote_id) from None
        if isinstance(observed, dict) and observed.get('id') == remote_id and permissions_match:
            return {'id': remote_id, 'state': 'confirmed'}
        return {'id': remote_id, 'state': 'accepted_unverified'}

    def delete_account(self, address, remote_id, confirmation):
        address = self._address(address)
        if confirmation != address:
            raise EmailProviderError('Confirmação de eliminação inválida')
        raw = self._account_raw(remote_id)
        if raw.get('emailAddress', '').casefold() != address.casefold():
            raise EmailProviderError('Identidade do recurso não confirmada')
        if type(raw.get('usedDiskQuota')) is not int or raw.get('usedDiskQuota') != 0 or raw.get('aliases') not in ({}, []):
            raise EmailProviderError('Conta com dados dependentes; eliminação bloqueada')
        result = self.set_object('Account', destroy=[remote_id], _allow_account=True,
                                 _write_action='mailbox.delete',
                                 _write_domain=address.rsplit('@', 1)[1])
        if remote_id not in result.get('destroyed', []):
            raise WriteUncertain(remote_id=remote_id)
        try:
            if any(item.get('id') == remote_id for item in self.list_principals('individual')):
                raise WriteUncertain(remote_id=remote_id)
        except EmailProviderError:
            raise WriteUncertain(remote_id=remote_id) from None
        return {'id': remote_id, 'state': 'confirmed'}

    def update_domain(self, remote_id, enabled):
        if not self._opaque_id(remote_id) or type(enabled) is not bool:
            raise ValueError('invalid domain update')
        result = self.set_object('Domain', update={remote_id: {'enable': enabled}})
        if remote_id not in result.get('updated', {}):
            raise WriteUncertain(remote_id=remote_id)
        try:
            observed = [item for item in self.list_principals('domain') if item.get('id') == remote_id]
        except EmailProviderError:
            raise WriteUncertain(remote_id=remote_id) from None
        if len(observed) != 1 or observed[0].get('enable') is not enabled:
            raise WriteUncertain(remote_id=remote_id)
        return {'id': remote_id, 'state': 'confirmed'}

    def delete_domain(self, domain, remote_id, confirmation):
        domain = self._domain(domain)
        if confirmation != domain:
            raise EmailProviderError('Confirmação de eliminação inválida')
        raw_matches = [item for item in self._query_objects('Domain', ['name', 'aliases'])
                       if item.get('id') == remote_id and item.get('name', '').casefold() == domain.casefold()]
        matches = raw_matches
        if len(matches) != 1:
            raise EmailProviderError('Identidade do recurso não confirmada')
        if matches[0].get('aliases') not in (None, {}, []):
            raise EmailProviderError('Domínio com aliases dependentes; eliminação bloqueada')
        accounts = self.list_principals('individual')
        lists = self.list_mailing_lists(remote_id)
        if any(email.rsplit('@', 1)[-1].casefold() == domain.casefold()
               for item in accounts for email in item.get('emails', [])) or lists:
            raise EmailProviderError('Domínio com recursos dependentes; eliminação bloqueada')
        result = self.set_object('Domain', destroy=[remote_id])
        if remote_id not in result.get('destroyed', []):
            raise WriteUncertain(remote_id=remote_id)
        try:
            if any(item.get('id') == remote_id for item in self.list_principals('domain')):
                raise WriteUncertain(remote_id=remote_id)
        except EmailProviderError:
            raise WriteUncertain(remote_id=remote_id) from None
        return {'id': remote_id, 'state': 'confirmed'}

    def create_mailing_list(self, address, recipients, description=''):
        address = self._address(address)
        if (not isinstance(recipients, (list, tuple, set)) or len(recipients) > 500
                or not isinstance(description, str) or len(description) > 500):
            raise ValueError('invalid mailing list')
        if any(not isinstance(item, str) or not EMAIL.fullmatch(item) for item in recipients):
            raise ValueError('invalid mailing list recipient')
        normalized = sorted(set(recipients), key=str.casefold)
        local, domain_name = address.rsplit('@', 1)
        domain_ids = [item.get('id') for item in self._query_objects('Domain', ['name'])
                      if isinstance(item, dict) and item.get('name', '').casefold() == domain_name.casefold()
                      and self._opaque_id(item.get('id'))]
        if len(domain_ids) != 1:
            raise EmailProviderError('Domínio Stalwart não confirmado')
        if any(item.get('emailAddress', '').casefold() == address.casefold()
               for item in self.list_mailing_lists(domain_ids[0])):
            raise EmailProviderError('Endereço já existe')
        if any(address.casefold() in {value.casefold() for value in item.get('emails', [])}
               for item in self.list_principals('individual')):
            raise EmailProviderError('Endereço já existe')
        fields = {'name': local, 'domainId': domain_ids[0], 'aliases': {},
                  'recipients': {item: True for item in normalized}}
        if description:
            fields['description'] = description
        creation_id = 'maily-' + uuid.uuid4().hex
        remote_id = self._creation_result('MailingList', creation_id, fields)
        try:
            observed = self.read_mailing_list(remote_id)
        except EmailProviderError:
            raise WriteUncertain(remote_id=remote_id) from None
        if (not isinstance(observed, dict) or observed.get('id') != remote_id
                or observed.get('emailAddress', '').casefold() != address.casefold()
                or observed.get('domainId') != domain_ids[0]
                or sorted(observed.get('recipients', []), key=str.casefold) != normalized
                or observed.get('description', '') != description):
            raise WriteUncertain(remote_id=remote_id)
        return {'id': remote_id, 'emailAddress': address, 'state': 'confirmed'}

    def set_mailing_list_recipients(self, remote_id, address, recipients):
        address = self._address(address)
        if not self._opaque_id(remote_id) or not isinstance(recipients, (list, tuple, set)) or len(recipients) > 500:
            raise ValueError('invalid mailing list')
        if any(not isinstance(item, str) or not EMAIL.fullmatch(item) for item in recipients):
            raise ValueError('invalid mailing list recipient')
        normalized = sorted(set(recipients), key=str.casefold)
        current = self.read_mailing_list(remote_id)
        if not current or current.get('emailAddress', '').casefold() != address.casefold():
            raise EmailProviderError('Identidade da lista não confirmada')
        result = self.set_object('MailingList', update={remote_id: {
            'recipients': {item: True for item in normalized}}}, _allow_mailing_list=True)
        if remote_id not in result.get('updated', {}):
            raise WriteUncertain(remote_id=remote_id)
        try:
            observed = self.read_mailing_list(remote_id)
        except EmailProviderError:
            raise WriteUncertain(remote_id=remote_id) from None
        if (not observed or observed.get('emailAddress', '').casefold() != address.casefold()
                or sorted(observed.get('recipients', []), key=str.casefold) != normalized):
            raise WriteUncertain(remote_id=remote_id)
        return {'id': remote_id, 'state': 'confirmed'}

    def delete_mailing_list(self, remote_id, address, confirmation):
        address = self._address(address)
        if (not self._opaque_id(remote_id) or not isinstance(confirmation, str)
                or confirmation.casefold() != address.casefold()):
            raise ValueError('invalid mailing list deletion confirmation')
        current = self.read_mailing_list(remote_id)
        if not current or current.get('emailAddress', '').casefold() != address.casefold():
            raise EmailProviderError('Identidade da lista não confirmada')
        result = self.set_object('MailingList', destroy=[remote_id], _allow_mailing_list=True)
        if remote_id not in result.get('destroyed', []):
            raise WriteUncertain(remote_id=remote_id)
        try:
            if self.read_mailing_list(remote_id) is not None:
                raise WriteUncertain(remote_id=remote_id)
        except EmailProviderError:
            raise WriteUncertain(remote_id=remote_id) from None
        return {'id': remote_id, 'state': 'confirmed'}

    def read_individual_identity(self, address):
        address = self._address(address)
        matches = [item for item in self.list_principals('individual')
                   if address.casefold() in {email.casefold() for email in item.get('emails', [])}]
        if len(matches) > 1:
            raise EmailProviderError('Identidade do recurso ambígua')
        if not matches:
            return None
        item = matches[0]
        if not self._opaque_id(item.get('id')):
            raise EmailProviderError('Identidade do recurso inválida')
        return {'id': item['id'], 'type': item.get('type'), 'emails': list(item.get('emails', [])),
                'name': item.get('name'), 'quota': item.get('quota'),
                'usedQuota': item.get('usedQuota'),
                'suspension_state': item.get('suspension_state')}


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
