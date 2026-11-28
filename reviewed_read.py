"""Restrict agent reads to operator-reviewed paths and content hashes."""
import base64
import hashlib
import hmac
import re
import os
import re

from file_paths import Denied, parts

MAX_BYTES = 5 * 1024 * 1024


class ReviewedReader:
    def __init__(self, engine, reviewed):
        if not isinstance(reviewed, dict):
            raise ValueError('invalid review manifest')
        self.engine = engine
        self.reviewed = {}
        for path, digest in reviewed.items():
            if (not parts(path) or not isinstance(digest, str) or
                    not re.fullmatch(r'[0-9a-f]{64}', digest)):
                raise ValueError('invalid review manifest entry')
            self.reviewed[path] = digest

    def execute(self, actor, operation, path='', *, audit_context=None, **kw):
        parts(path)
        if operation == 'list':
            prefix = path + '/' if path else ''
            allowed = {entry[len(prefix):].split('/', 1)[0]
                       for entry in self.reviewed if entry.startswith(prefix)}
            entries = self.engine.execute(actor, 'list', path, audit_context=audit_context, **kw)
            return [entry for entry in entries if entry['name'] in allowed]
        if operation == 'read':
            digest = self.reviewed.get(path)
            if not digest:
                raise Denied('file not reviewed')
            result = self.engine.execute(actor, 'read', path, audit_context=audit_context)
            raw = base64.b64decode(result['data'], validate=True)
            actual = hashlib.sha256(raw).hexdigest()
            if not hmac.compare_digest(actual, digest):
                raise Denied('review expired')
            return result
        raise Denied('read only')


class StorageMeasurementReader:
    """Add root-only usage measurement without widening list/read scope."""
    def __init__(self, reader, engine):
        if not callable(getattr(reader, 'execute', None)):
            raise ValueError('invalid file reader')
        self.reader = reader
        self.engine = engine

    def execute(self, actor, operation, path='', *, audit_context=None, **kwargs):
        if operation == 'measure':
            if path != '' or kwargs:
                raise Denied('measurement arguments unavailable')
            return self.engine.measure_storage(actor, audit_context=audit_context)
        return self.reader.execute(actor, operation, path,
                                   audit_context=audit_context, **kwargs)


class DynamicReader:
    """Internal laboratory reader; intentionally not wired to the agent protocol."""
    SENSITIVE = re.compile(
        r'(^\.env(?:\.|$)|(^|[/_.-])(wp-config|config|configuration|credentials?|secrets?|private|id_rsa|id_ed25519)([/_.-]|$)|\.(?:pem|key|p12|pfx|ppk|bak|backup|old|sql|dump|zip|tar|gz)$)',
        re.IGNORECASE)

    def __init__(self, engine, allowed_paths, exceptions=frozenset()):
        if not isinstance(allowed_paths, (set, frozenset)):
            raise ValueError('dynamic reads require an explicit synthetic path allowlist')
        if not isinstance(exceptions, (set, frozenset)):
            raise ValueError('sensitive path exceptions must be explicit')
        self.engine = engine
        self.allowed_paths = frozenset(allowed_paths)
        self.exceptions = frozenset(exceptions)
        for path in self.allowed_paths:
            if path and not parts(path):
                raise ValueError('invalid dynamic path')
        for path in self.exceptions:
            if not parts(path):
                raise ValueError('invalid sensitive path exception')

    def _sensitive(self, path):
        return path not in self.exceptions and bool(self.SENSITIVE.search(path))

    def _allowed(self, path):
        return any(path == scope or (scope and path.startswith(scope.rstrip('/') + '/'))
                   or scope == '' for scope in self.allowed_paths)

    @staticmethod
    def _signature(info):
        return (info.st_dev, info.st_ino, info.st_size,
                info.st_mtime_ns, info.st_ctime_ns)

    def read(self, path):
        parts(path)
        if not self._allowed(path):
            raise Denied('path not permitted by laboratory policy')
        if self._sensitive(path):
            raise Denied('sensitive path protected')
        try:
            directory, fd, before = self.engine.file(path)
        except (OSError, ValueError) as exc:
            raise Denied('file unavailable') from exc
        try:
            if before.st_size > MAX_BYTES:
                raise Denied('too large')
            data = bytearray()
            while len(data) <= MAX_BYTES:
                chunk = os.read(fd, min(65536, MAX_BYTES + 1 - len(data)))
                if not chunk:
                    break
                data.extend(chunk)
            after = os.fstat(fd)
            if len(data) > MAX_BYTES:
                raise Denied('too large')
            if self._signature(before) != self._signature(after) or len(data) != after.st_size:
                raise Denied('file changed during read')
            raw = bytes(data)
            return {'data': base64.b64encode(raw).decode('ascii'),
                    'sha256': hashlib.sha256(raw).hexdigest()}
        finally:
            os.close(fd)
            os.close(directory)

    def execute(self, actor, operation, path='', *, audit_context=None, **kwargs):
        parts(path)
        if not self._allowed(path):
            raise Denied('path not permitted by laboratory policy')
        if operation == 'read' and not kwargs:
            return self.engine.audited(actor, 'read', path, lambda: self.read(path), audit_context)
        if operation == 'list' and set(kwargs) <= {'query'}:
            rows = self.engine.execute(actor, 'list', path, audit_context=audit_context, **kwargs)
            return [row for row in rows
                    if self._allowed('/'.join(filter(None, (path, row['name']))))
                    and not self._sensitive('/'.join(filter(None, (path, row['name']))))]
        raise Denied('dynamic laboratory reader supports read and list only')
