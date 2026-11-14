"""Read-only Stalwart smoke test, restricted to an isolated loopback lab.

Use only a disposable Stalwart instance and a lab-only API key. This script
does not test writes or establish which Stalwart edition is running.
"""
from __future__ import annotations

import argparse
import getpass
import ipaddress
from urllib.parse import urlsplit
from unittest.mock import patch

import requests


def validate_loopback_url(value: str) -> str:
    """Accept only an explicit plain-HTTP URL to a loopback IP literal."""
    if not isinstance(value, str) or value != value.strip():
        raise ValueError("URL must be an explicit loopback HTTP origin")
    try:
        parsed = urlsplit(value)
        port = parsed.port
        address = ipaddress.ip_address(parsed.hostname or "")
    except ValueError as exc:
        raise ValueError("URL must be an explicit loopback HTTP origin") from exc
    if (parsed.scheme != "http" or address not in {
            ipaddress.ip_address("127.0.0.1"), ipaddress.ip_address("::1")}
            or port is None
            or not 1 <= port <= 65535
            or parsed.username is not None or parsed.password is not None
            or parsed.path not in ("", "/") or parsed.query or parsed.fragment):
        raise ValueError("URL must be an explicit loopback HTTP origin")
    authority = f"[{address.compressed}]" if address.version == 6 else address.compressed
    return f"http://{authority}:{port}"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url", help="loopback API origin, e.g. http://127.0.0.1:8080")
    args = parser.parse_args()
    try:
        endpoint = validate_loopback_url(args.url)
    except ValueError as exc:
        parser.error(str(exc))

    api_key = getpass.getpass("Disposable Stalwart lab API key: ")
    if not api_key:
        parser.error("an API key is required")

    # StalwartAdapter's production endpoint allowlist is deliberately strict.
    # This process-local override admits only the URL validated above; the
    # production module and its allowlist are not changed.
    from maily.adapters import stalwart

    session = requests.Session()
    session.trust_env = False

    def lab_endpoint(candidate):
        if candidate != endpoint:
            raise ValueError("endpoint changed after validation")
        return endpoint

    with patch.object(stalwart, "canonical_stalwart_endpoint", lab_endpoint):
        adapter = stalwart.StalwartAdapter(
            endpoint, api_key, timeout=5, session=session)
        if not adapter.health().get("ready"):
            raise RuntimeError("Stalwart readiness check failed")
        capabilities = adapter.capabilities()
        if "urn:stalwart:jmap" not in capabilities:
            raise RuntimeError("Stalwart management JMAP capability is absent")
        domains = adapter.list_principals("domain")
        accounts = adapter.list_principals("individual")
        mailing_lists = adapter.list_mailing_lists()

    print("Stalwart loopback read smoke test: OK")
    print("JMAP management capability: present")
    print(f"Domains: {len(domains)}; user accounts: {len(accounts)}; mailing lists: {len(mailing_lists)}")
    print("No resource names, addresses, credentials, or response bodies were printed.")
    print("This read-only test does not establish free-edition licensing or test writes.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
