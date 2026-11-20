from __future__ import annotations

import unittest

from core.application_gateway_broker_client import (
    ApplicationGatewayBrokerClient, BrokerUnavailable)


class _Response:
    def __init__(self, status=200, result=None):
        self.status = status
        self.result = result or {}
    def __enter__(self):
        return self
    def __exit__(self, *_args):
        return False
    def read(self, _limit):
        import json
        return json.dumps(self.result).encode()


class _Opener:
    def __init__(self, response=None, error=None):
        self.response, self.error, self.request = response, error, None
    def open(self, request, timeout):
        self.request = request
        self.timeout = timeout
        if self.error:
            raise self.error
        return self.response


class ApplicationGatewayBrokerClientTests(unittest.TestCase):
    def client(self, response=None, error=None):
        client = object.__new__(ApplicationGatewayBrokerClient)
        client._base = "https://broker.internal"
        client._timeout = 3.0
        client._opener = _Opener(response, error)
        return client

    def test_revocation_uses_fixed_path_payload_and_requires_confirmation(self):
        client = self.client(_Response(result={"status": "revoked"}))
        self.assertTrue(client.revoke_session(
            "sql-manager-broker", "A" * 40, "authorization_revoked"))
        self.assertEqual(client._opener.request.full_url,
                         "https://broker.internal/v1/sessions/revoke")
        self.assertIn(b"gateway_session_ref", client._opener.request.data)
        self.assertFalse(client.revoke_session(
            "other", "A" * 40, "authorization_revoked"))

    def test_cleanup_is_bounded_and_rejects_unconfirmed_or_bad_result(self):
        client = self.client(_Response(result={"status": "ok", "cleaned": 2}))
        self.assertEqual(client.cleanup_expired(limit=3), 2)
        self.assertEqual(client._opener.request.full_url,
                         "https://broker.internal/v1/leases/cleanup")
        with self.assertRaises(ValueError):
            client.cleanup_expired(limit=True)
        failed = self.client(_Response(result={"status": "unconfirmed", "cleaned": 0}))
        with self.assertRaises(BrokerUnavailable):
            failed.cleanup_expired(limit=4)


if __name__ == "__main__":
    unittest.main()
