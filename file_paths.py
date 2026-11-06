"""Portable validation for paths accepted by the file browsing UI."""
import re


class Denied(ValueError):
    pass


BLOCKED = re.compile(r'(^\.|(^|[._-])(config|secret|password|passwd|credential|private|backup|dump|token|key)([._-]|$)|\.(?:env|pem|key|p12|pfx|sql|bak|zip|gz|tar)$)', re.I)
SAFE = re.compile(r'^[\w .()\-]+$', re.UNICODE)


def parts(path):
    if not isinstance(path, str) or len(path) > 1024 or path.startswith('/') or '\\' in path:
        raise Denied('invalid path')
    if not path:
        return []
    result = path.split('/')
    if (len(result) > 32 or any(not part or len(part) > 180 or part in ('.', '..') or
                                not SAFE.fullmatch(part) or BLOCKED.search(part)
                                for part in result)):
        raise Denied('restricted path')
    return result
