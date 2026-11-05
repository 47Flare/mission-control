"""Read-only Stalwart probe for execution inside the authorized BO environment.

Uses STALWART_API_URL/KEY/KEY_ID from the current process environment and
prints a small metadata-only report. It never prints API responses or secrets.
"""
import json
import os
import sys

from email_manager import EmailProviderError, StalwartAdapter


TARGET = 'all' + '@47flare.com'
DOMAIN = '47flare.com'


def run(provider):
    domains = provider.list_principals('domain')
    accounts = provider.list_principals('individual')
    target = next((item for item in accounts if TARGET.casefold() in {
        value.casefold() for value in item.get('emails', [])
    }), None)
    dns = provider.list_dns_records(DOMAIN)
    dkim_records = [record for record in dns if '_domainkey.' in record['name'].casefold()]
    report = {
        'connection': 'available',
        'tls_validation': 'enabled by adapter',
        'domains_count': len(domains),
        'mailboxes_count': len(accounts),
        'quota_fields_count': sum('quota' in item for item in accounts),
        'used_fields_count': sum('usedQuota' in item for item in accounts),
        'target': {
            'address': TARGET,
            'exists': target is not None,
            'principal_id': target.get('id') if target else None,
            'resource_type': target.get('type', 'individual') if target else None,
            'quota_raw': target.get('quota') if target else None,
            'used_raw': target.get('usedQuota') if target else None,
            'additional_addresses_count': max(0, len(target.get('emails', [])) - 1) if target else None,
            'status': 'not provided by confirmed projection' if target else None,
            'quota_units': 'not confirmed',
            'aliases': 'additional addresses are candidates only; type is not confirmed',
        },
        'dns': {
            'records_count': len(dns),
            'dkim_record_names': [record['name'] for record in dkim_records],
            'dkim_scope': 'names returned by this API response only; absence is not proof of no signing configuration',
            'catch_all': 'not confirmed by the confirmed read endpoints',
        },
    }
    return report


def main():
    if not all(os.environ.get(key) for key in ('STALWART_API_URL', 'STALWART_API_KEY')):
        print(json.dumps({'connection': 'blocked', 'reason': 'authorized backend environment variables are unavailable'}))
        return 2
    try:
        report = run(StalwartAdapter())
    except EmailProviderError as exc:
        # Adapter messages are deliberately sanitized; never print exception details
        # from requests or the HTTP response itself.
        print(json.dumps({'connection': 'failed', 'reason': str(exc)}))
        return 1
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == '__main__':
    sys.exit(main())
