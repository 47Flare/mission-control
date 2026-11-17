"""Expected/public DNS projection tests; resolver is always a synthetic fixture."""
import unittest

from maily.dns_diagnostics import diagnose_domain_dns


ZONE = '''
$ORIGIN example.test.
$TTL 3600
@ IN MX 10 mx.example.test.
@ IN TXT "v=spf1 mx -all"
_dmarc IN TXT "v=DMARC1; p=reject"
s1._domainkey IN TXT "v=DKIM1; k=rsa; p=AbCd123"
'''


class FixtureResolver:
    def __init__(self, records):
        self.records = records
        self.calls = []

    def resolve(self, name, rrtype):
        self.calls.append((name, rrtype))
        result = self.records.get((name, rrtype), [])
        if isinstance(result, Exception):
            raise result
        return result


class MailyDnsDiagnosticsTests(unittest.TestCase):
    def test_reports_expected_zone_and_only_uses_supplied_resolver(self):
        checks = diagnose_domain_dns('example.test', ZONE)
        self.assertEqual([item['kind'] for item in checks], ['MX', 'SPF', 'DMARC', 'DKIM'])
        self.assertEqual(checks[0]['expected'], ['10 mx.example.test'])
        self.assertEqual(checks[1]['expected'], ['v=spf1 mx -all'])
        self.assertEqual(checks[2]['expected'], ['v=DMARC1; p=reject'])
        self.assertEqual(checks[3]['expected'], ['v=DKIM1; k=rsa; p=AbCd123'])
        self.assertTrue(all(item['status'] == 'not_verified' for item in checks))

    def test_compares_published_values_and_distinguishes_missing_mismatch(self):
        resolver = FixtureResolver({
            ('example.test', 'MX'): ['10 mx.example.test.'],
            ('example.test', 'TXT'): ['v=spf1 mx -all'],
            ('_dmarc.example.test', 'TXT'): ['v=DMARC1; p=none'],
            ('s1._domainkey.example.test', 'TXT'): ['v=DKIM1; k=rsa; p=AbCd123'],
        })
        checks = diagnose_domain_dns('example.test', ZONE, resolver=resolver)
        self.assertEqual([item['status'] for item in checks], ['match', 'match', 'mismatch', 'match'])
        self.assertEqual(len(resolver.calls), 4)
        self.assertNotIn('privateKey', str(checks))

    def test_missing_public_records_are_reported_without_retry_or_write(self):
        resolver = FixtureResolver({})
        checks = diagnose_domain_dns('example.test', ZONE, resolver=resolver)
        self.assertEqual([item['status'] for item in checks], ['missing'] * 4)

    def test_private_key_fields_from_jmap_are_never_projected(self):
        signature = {
            'id': 'sig-1', 'domainId': 'domain-1', 'selector': 'rotated',
            '@type': 'Dkim1Ed25519Sha256', 'publicKey': 'SafePublicValue',
            'privateKey': {'secret': 'do-not-copy'},
        }
        checks = diagnose_domain_dns('example.test', '', dkim_signatures=[signature])
        dkim = next(item for item in checks if item['kind'] == 'DKIM')
        self.assertEqual(dkim['name'], 'rotated._domainkey.example.test')
        self.assertIn('SafePublicValue', dkim['expected'][0])
        self.assertNotIn('do-not-copy', str(checks))

    def test_malformed_server_zone_fails_closed_but_keeps_the_page_usable(self):
        checks = diagnose_domain_dns('example.test', '$INCLUDE /etc/passwd')
        self.assertEqual(len(checks), 3)
        self.assertTrue(all(item['zone_status'] == 'invalid_or_unavailable' for item in checks))
        self.assertTrue(all(item['status'] == 'not_verified' for item in checks))


if __name__ == '__main__':
    unittest.main()
