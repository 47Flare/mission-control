"""Core-to-file-service contract; it contains no Flask or transport dependency."""
from dataclasses import dataclass
import re


HOSTING_ID = re.compile(r'^[0-9a-f]{32}$')
ACCOUNT_ID = re.compile(r'^[0-9a-f]{32}$')
ACTOR_ID = re.compile(r'^[A-Za-z0-9_.:-]{1,128}$')
AUTHORIZATION_KEYS = {
    'issuer', 'actor_type', 'owner_account_id', 'access_account_id',
    'permission', 'delegated',
}


class FileServiceUnavailable(RuntimeError):
    """No read-only file service is configured."""


class FileServiceContractError(ValueError):
    """The caller or remote service violated the read-only file contract."""


@dataclass(frozen=True)
class FileAccessContext:
    """Authorization context built by the Core after checking live grants."""
    hosting_id: str
    actor: str
    actor_type: str
    owner_account_id: str
    access_account_id: str
    permission: str
    delegated: bool

    def __post_init__(self):
        if not isinstance(self.hosting_id, str) or not HOSTING_ID.fullmatch(self.hosting_id):
            raise FileServiceContractError('invalid hosting identity')
        for name, value in (('owner account', self.owner_account_id),
                            ('access account', self.access_account_id)):
            if not isinstance(value, str) or not ACCOUNT_ID.fullmatch(value):
                raise FileServiceContractError('invalid ' + name + ' identity')
        if not isinstance(self.delegated, bool):
            raise FileServiceContractError('invalid delegation state')
        if self.actor_type == 'superadmin':
            if (self.actor != 'superadmin' or self.permission != 'superadmin' or
                    self.owner_account_id != self.access_account_id or self.delegated):
                raise FileServiceContractError('invalid superadmin context')
        elif self.actor_type == 'user':
            if (not isinstance(self.actor, str) or not self.actor.startswith('user:') or
                    not ACTOR_ID.fullmatch(self.actor[5:]) or self.permission != 'files:view' or
                    self.delegated != (self.owner_account_id != self.access_account_id)):
                raise FileServiceContractError('invalid user authorization context')
        else:
            raise FileServiceContractError('invalid actor type')

    def to_claim(self):
        return {
            'issuer': 'mission-control-core',
            'actor_type': self.actor_type,
            'owner_account_id': self.owner_account_id,
            'access_account_id': self.access_account_id,
            'permission': self.permission,
            'delegated': self.delegated,
        }

    @classmethod
    def from_claim(cls, hosting_id, actor, claim):
        if not isinstance(claim, dict) or set(claim) != AUTHORIZATION_KEYS:
            raise FileServiceContractError('invalid Core authorization claim')
        if claim.get('issuer') != 'mission-control-core':
            raise FileServiceContractError('untrusted authorization issuer')
        return cls(
            hosting_id=hosting_id,
            actor=actor,
            actor_type=claim['actor_type'],
            owner_account_id=claim['owner_account_id'],
            access_account_id=claim['access_account_id'],
            permission=claim['permission'],
            delegated=claim['delegated'],
        )


class FileReadService:
    """Narrow `list`/`read` service facade over a configured adapter callable."""
    def __init__(self, adapter):
        if not callable(adapter):
            raise FileServiceUnavailable('file read adapter unavailable')
        self.adapter = adapter

    def execute(self, context, operation, path='', **args):
        if not isinstance(context, FileAccessContext):
            raise FileServiceContractError('Core authorization context required')
        if operation not in ('list', 'read'):
            raise FileServiceContractError('operation unavailable')
        allowed = {'query'} if operation == 'list' else set()
        if set(args) - allowed:
            raise FileServiceContractError('unsupported file service arguments')
        return self.adapter(context.hosting_id, context.actor, operation, path,
                            authorization_context=context.to_claim(), **args)
