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
_RESOURCE_REF = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,159}$")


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


@dataclass(frozen=True)
class StorageMeasureContext:
    """Core-signed service assertion used only for a hosting root measurement."""
    hosting_id: str
    resource_id: str
    account_id: str
    provider_id: str = "servers-manager"
    permission: str = "hosting:storage:measure"

    def __post_init__(self):
        if not isinstance(self.hosting_id, str) or not HOSTING_ID.fullmatch(self.hosting_id):
            raise FileServiceContractError("invalid hosting identity")
        for name, value in (("resource", self.resource_id), ("account", self.account_id)):
            if not isinstance(value, str) or not _RESOURCE_REF.fullmatch(value):
                raise FileServiceContractError("invalid " + name + " reference")
        if self.provider_id != "servers-manager" or self.permission != "hosting:storage:measure":
            raise FileServiceContractError("invalid storage measurement authority")

    def to_claim(self):
        return {"issuer": "mission-control-core", "actor_type": "service",
                "provider_id": self.provider_id, "permission": self.permission,
                "resource_id": self.resource_id, "account_id": self.account_id}

    @classmethod
    def from_claim(cls, hosting_id, actor, claim):
        if (actor != "plugin:servers-manager" or not isinstance(claim, dict)
                or set(claim) != {"issuer", "actor_type", "provider_id", "permission",
                                  "resource_id", "account_id"}
                or claim.get("issuer") != "mission-control-core"
                or claim.get("actor_type") != "service"):
            raise FileServiceContractError("invalid storage measurement assertion")
        return cls(hosting_id=hosting_id, resource_id=claim["resource_id"],
                   account_id=claim["account_id"], provider_id=claim["provider_id"],
                   permission=claim["permission"])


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


class FileStorageMeasureService:
    """Narrow Core service for a configured Filer root; accepts no path."""
    _RESULT_KEYS = {"usage_bytes", "measured_at", "completeness", "error_code"}
    _ERROR_CODES = frozenset({
        "directory_unavailable", "entry_unavailable", "mount_boundary_skipped",
        "measurement_timeout", "measurement_node_limit", "measurement_byte_limit",
        "allocated_size_unavailable", "unsupported_entry_skipped",
        "measurement_incomplete", "measurement_failed",
    })

    def __init__(self, adapter):
        if not callable(adapter):
            raise FileServiceUnavailable("file storage measurement unavailable")
        self.adapter = adapter

    def measure(self, context):
        if not isinstance(context, StorageMeasureContext):
            raise FileServiceContractError("Core hosting measurement context required")
        try:
            value = self.adapter(
                context.hosting_id, "plugin:servers-manager", "measure", "",
                authorization_context=context.to_claim())
        except Exception as exc:
            raise FileServiceUnavailable("file storage measurement unavailable") from exc
        if not isinstance(value, dict) or set(value) != self._RESULT_KEYS:
            raise FileServiceContractError("invalid Filer measurement result")
        usage = value["usage_bytes"]
        if usage is not None and (type(usage) is not int or not 0 <= usage <= 2**63 - 1):
            raise FileServiceContractError("invalid Filer measurement bytes")
        completeness = value["completeness"]
        if completeness not in {"complete", "partial", "unavailable"}:
            raise FileServiceContractError("invalid Filer measurement state")
        if ((completeness == "complete" and usage is None)
                or (completeness == "unavailable" and usage is not None)):
            raise FileServiceContractError("inconsistent Filer measurement")
        measured_at = value["measured_at"]
        if not isinstance(measured_at, str) or not measured_at or len(measured_at) > 40:
            raise FileServiceContractError("invalid Filer measurement timestamp")
        error_code = value["error_code"]
        if error_code is not None and error_code not in self._ERROR_CODES:
            raise FileServiceContractError("invalid Filer measurement error")
        if (completeness == "complete") != (error_code is None):
            raise FileServiceContractError("inconsistent Filer measurement error")
        return dict(value)
