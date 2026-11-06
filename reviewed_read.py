"""Restrict agent reads to operator-reviewed paths and content hashes."""
import base64
import hashlib
import hmac
import re

from file_paths import Denied, parts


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

    def execute(self, actor, operation, path='', **kw):
        parts(path)
        if operation == 'list':
            prefix = path + '/' if path else ''
            allowed = {entry[len(prefix):].split('/', 1)[0]
                       for entry in self.reviewed if entry.startswith(prefix)}
            entries = self.engine.execute(actor, 'list', path, **kw)
            return [entry for entry in entries if entry['name'] in allowed]
        if operation == 'read':
            digest = self.reviewed.get(path)
            if not digest:
                raise Denied('file not reviewed')
            result = self.engine.execute(actor, 'read', path)
            raw = base64.b64decode(result['data'], validate=True)
            actual = hashlib.sha256(raw).hexdigest()
            if not hmac.compare_digest(actual, digest):
                raise Denied('review expired')
            return result
        raise Denied('read only')
