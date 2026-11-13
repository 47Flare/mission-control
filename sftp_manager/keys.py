"""Strict OpenSSH public-key validation without implementing cryptography."""
from __future__ import annotations

import base64
import hashlib
import struct


class InvalidPublicKey(ValueError):
    pass


def validate_ed25519_public_key(value: object) -> tuple[str, str]:
    if not isinstance(value, str) or len(value) > 8192:
        raise InvalidPublicKey("Provide one OpenSSH Ed25519 public key.")
    fields = value.strip().split(None, 2)
    if len(fields) not in (2, 3) or fields[0] != "ssh-ed25519":
        raise InvalidPublicKey("Only OpenSSH ssh-ed25519 keys are accepted.")
    if len(fields) == 3 and any(ord(char) < 32 or ord(char) == 127 for char in fields[2]):
        raise InvalidPublicKey("The key comment contains control characters.")
    try:
        blob = base64.b64decode(fields[1], validate=True)
    except (ValueError, TypeError) as exc:
        raise InvalidPublicKey("The public key encoding is invalid.") from exc
    if len(blob) < 4:
        raise InvalidPublicKey("The public key payload is invalid.")
    size = struct.unpack(">I", blob[:4])[0]
    if size != len(b"ssh-ed25519") or blob[4:4 + size] != b"ssh-ed25519":
        raise InvalidPublicKey("The key payload does not contain Ed25519.")
    offset = 4 + size
    if len(blob) < offset + 4:
        raise InvalidPublicKey("The public key payload is truncated.")
    key_size = struct.unpack(">I", blob[offset:offset + 4])[0]
    key = blob[offset + 4:]
    if key_size != 32 or len(key) != 32:
        raise InvalidPublicKey("Ed25519 public keys must contain 32 bytes.")
    canonical = "ssh-ed25519 " + base64.b64encode(blob).decode("ascii")
    if len(fields) == 3:
        canonical += " " + fields[2]
    fingerprint = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")
    return canonical, fingerprint
