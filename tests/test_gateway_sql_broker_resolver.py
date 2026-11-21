import unittest

from core.application_gateway_signon_host import _BrokerConfigResolver, _BrokerSQLProvider


class HostPort:
    def _read_configuration(self):
        return {"accounts": {"a": {"server_ids": ["s1"]}, "b": {"server_ids": ["s2"]}},
                "servers": {"s1": {}, "s2": {}}}

    def _mariadb_config(self, server, _details, _assignment):
        return server


class AdapterProvider:
    def __init__(self, resolver):
        self.resolver = resolver

    def for_server(self, account, server):
        if server not in self.resolver.server_ids_for_account(account):
            raise PermissionError
        return self.resolver.for_server(account, server)


class BrokerResolverTests(unittest.TestCase):
    def test_provider_protocol_and_account_isolation(self):
        host = HostPort()
        resolver = _BrokerConfigResolver(host)
        provider = _BrokerSQLProvider(host, AdapterProvider(resolver))
        self.assertEqual(provider.for_server("a", "s1"), "s1")
        self.assertEqual(resolver("a"), "s1")
        with self.assertRaises(PermissionError):
            provider.for_server("a", "s2")
        with self.assertRaises(PermissionError):
            resolver.for_server("unknown", "s1")


if __name__ == "__main__":
    unittest.main()
