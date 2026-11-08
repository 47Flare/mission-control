"""Plugin lifecycle and optional-peer tests; all adapters are synthetic."""
import importlib
import builtins
import socket
import sqlite3
import threading
import unittest
from unittest.mock import patch

from ticker_gateway import TickerPlugin
from ticker_gateway.configuration import TickerConfig
from ticker_gateway.errors import AdapterUnavailable
from ticker_gateway.models import EmailOrigin, InboundEnvelope
from ticker_gateway.workers import WorkerRuntime
from test_ticker_gateway_service import (FakeCore, FakeMailService, FakeSupport, SQLiteStore,
                                          TRUSTED_LAB_SIGNAL, raw_email)
from ticker_gateway_lab_migrations import create_synthetic_database


class TickerPluginTests(unittest.TestCase):
    def setUp(self):
        self.db = create_synthetic_database()

    def tearDown(self):
        self.db.close()

    def envelope(self, uid=1):
        return InboundEnvelope(EmailOrigin('INBOX', 'lab-uidvalidity', uid), raw_email(), TRUSTED_LAB_SIGNAL)

    def test_admin_status_names_the_missing_inbound_transport(self):
        payload = TickerPlugin()._admin_status()

        self.assertEqual(payload["state"], "disabled")
        self.assertFalse(payload["inbound_transport"])
        self.assertIn("inbound_transport", payload["missing_dependencies"])
        self.assertIn("support_center", payload["missing_dependencies"])

    def test_isolated_ticker_initializes_without_peers_and_is_inert_by_default(self):
        plugin = TickerPlugin()
        self.assertEqual(plugin.ingest(self.envelope()).status, 'disabled')
        self.assertEqual(plugin.dispatch_one('outbox-x'), 'disabled')
        self.assertFalse(plugin.status.enabled)
        self.assertFalse(plugin.status.automatic_processing_enabled)
        self.assertFalse(plugin.status.automatic_delivery_enabled)
        self.assertFalse(plugin.status.store_available)
        self.assertFalse(plugin.status.core_available)
        self.assertFalse(plugin.status.support_available)
        self.assertFalse(plugin.status.mail_service_available)
        self.assertFalse(plugin.status.inbound_transport_available)
        self.assertFalse(plugin.status.routes_mounted)
        self.assertFalse(plugin.status.workers_running)

    def test_disabled_plugin_has_no_storage_or_adapter_effects(self):
        class StoreMustNotRun:
            def transaction(self):
                raise AssertionError('disabled plugin touched persistence')

        class PeerMustNotRun:
            def __getattr__(self, _name):
                raise AssertionError('disabled plugin called an adapter')

        plugin = TickerPlugin(store=StoreMustNotRun(), core=PeerMustNotRun(),
                              support=PeerMustNotRun(), mail_service=PeerMustNotRun())
        self.assertEqual(plugin.ingest(self.envelope()).reason, 'ticker_disabled')
        self.assertEqual(plugin.prepare_public_reply('reply-x'), 'disabled')
        self.assertEqual(plugin.dispatch_one('outbox-x'), 'disabled')

    def test_support_absent_routes_authenticated_message_to_triage(self):
        store = SQLiteStore(self.db)
        plugin = TickerPlugin(config=TickerConfig(enabled=True, automatic_processing=True),
                              store=store, core=FakeCore(), support=None)
        result = plugin.ingest(self.envelope())
        self.assertEqual((result.status, result.reason), ('triage', 'support_unavailable'))
        with self.db.connect() as db:
            self.assertEqual(db.execute('SELECT state FROM gateway_ingest').fetchone()[0], 'triage')
            self.assertEqual(db.execute('SELECT COUNT(*) FROM gateway_triage').fetchone()[0], 1)

    def test_maily_absent_disables_delivery_without_breaking_plugin_load(self):
        plugin = TickerPlugin(config=TickerConfig(enabled=True, automatic_delivery=True),
                              store=SQLiteStore(self.db), core=FakeCore(), support=FakeSupport())
        self.assertTrue(plugin.status.enabled)
        self.assertFalse(plugin.status.mail_service_available)
        self.assertEqual(plugin.dispatch_one('outbox-x'), 'mail_service_unavailable')

    def test_core_adapter_outage_is_sanitized_and_ingest_reservation_rolls_back(self):
        class DownCore:
            def authenticate_inbound(self, *_args):
                raise AdapterUnavailable('core_unavailable')

        plugin = TickerPlugin(config=TickerConfig(enabled=True, automatic_processing=True),
                              store=SQLiteStore(self.db), core=DownCore(), support=FakeSupport())
        result = plugin.ingest(self.envelope())
        self.assertEqual((result.status, result.reason), ('unavailable', 'core_unavailable'))
        with self.db.connect() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM gateway_ingest').fetchone()[0], 0)

    def test_support_adapter_outage_is_sanitized_and_ingest_reservation_rolls_back(self):
        class DownSupport:
            def find_ticket_matches(self, *_args):
                raise AdapterUnavailable('support_unavailable')

        plugin = TickerPlugin(config=TickerConfig(enabled=True, automatic_processing=True),
                              store=SQLiteStore(self.db), core=FakeCore(), support=DownSupport())
        result = plugin.ingest(self.envelope())
        self.assertEqual((result.status, result.reason), ('unavailable', 'support_unavailable'))
        with self.db.connect() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM gateway_ingest').fetchone()[0], 0)

    def test_worker_configuration_cannot_start_an_unimplemented_worker(self):
        with self.assertRaisesRegex(ValueError, 'workers are not implemented'):
            TickerConfig(enabled=True, workers_enabled=True)
        runtime = WorkerRuntime()
        self.assertFalse(runtime.status.running)
        with self.assertRaisesRegex(RuntimeError, 'workers are not implemented'):
            runtime.start()
        self.assertFalse(runtime.status.running)

    def test_import_and_initialization_start_no_socket_or_thread(self):
        with patch.object(socket, 'socket', side_effect=AssertionError('socket access')), \
             patch.object(socket, 'create_connection', side_effect=AssertionError('network access')), \
             patch.object(threading.Thread, 'start', side_effect=AssertionError('thread start')), \
             patch.object(builtins, 'open', side_effect=AssertionError('file access')), \
             patch.object(sqlite3, 'connect', side_effect=AssertionError('database access')):
            importlib.reload(importlib.import_module('ticker_gateway.plugin'))
            plugin = TickerPlugin()
            self.assertFalse(plugin.status.workers_running)


if __name__ == '__main__':
    unittest.main()
