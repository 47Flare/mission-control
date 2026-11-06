"""Opt-in integration test; run alone in the provisioned pilot process."""
import os
import unittest


@unittest.skipUnless(os.environ.get('SQL_ELER_REAL_E2E') == '1', 'real MariaDB pilot is opt-in')
class MariaDBFlaskIntegration(unittest.TestCase):
    def test_real_catalog_and_audit(self):
        import configparser
        import json
        import secrets
        import socket
        import subprocess
        import stat
        import sys
        import tempfile
        from unittest.mock import patch

        self.assertEqual(os.environ.get('FLAREBO_LAB'), '1')
        self.assertNotIn('test_panel', sys.modules, 'run this test in a fresh isolated process')
        credentials = '/opt/sql-eler-pilot/credentials-lab.cnf'
        ca = '/opt/sql-eler-pilot/ca.crt'
        self.assertEqual(os.getuid(), os.stat(credentials).st_uid)
        self.assertEqual(stat.S_IMODE(os.stat(credentials).st_mode), 0o600)
        self.assertTrue(os.path.isfile(ca))
        parser = configparser.ConfigParser(interpolation=None, strict=True)
        parser.read(credentials)
        self.assertEqual(parser['client']['user'], 'sql_eler_lab_ro')
        self.assertEqual(parser['client']['host'], '10.50.0.10')
        self.assertEqual(int(parser['client']['port']), 3306)
        original_create = socket.create_connection
        original_connect = socket.socket.connect
        original_connect_ex = socket.socket.connect_ex
        original_popen = subprocess.Popen
        self.addCleanup(setattr, socket, 'create_connection', original_create)
        self.addCleanup(setattr, socket.socket, 'connect', original_connect)
        self.addCleanup(setattr, socket.socket, 'connect_ex', original_connect_ex)
        self.addCleanup(setattr, subprocess, 'Popen', original_popen)

        def lab_connect(sock, address):
            if address != ('10.50.0.10', 3306):
                raise OSError('Endpoint outside test scope')
            return original_connect(sock, address)

        import test_panel as f
        from tests.test_database_authorizer import DatabaseAuthorizerTests
        fixture = DatabaseAuthorizerTests()
        fixture.setUp()
        ident = fixture.ids['authorized_a']
        fixture.principal(fixture.owner_client, f.CA)
        with f.app.app_context(), f.clients.connect() as db:
            db.execute('UPDATE database_catalog SET name=? WHERE id=?', ('sql_eler_lab', ident))
        fd, path = tempfile.mkstemp(dir=os.environ['TEMP'], suffix='.json')
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, 'w') as out:
                json.dump({'servers': {fixture.server_id: {'host': '10.50.0.10', 'port': 3306,
                    'credentials_file': credentials, 'ca_file': ca,
                    'cursor_hmac_key': secrets.token_hex(32)}}}, out)
            f.app.config['SQL_READ_PROVIDER'] = 'mariadb'
            f.app.config['SQL_READ_CONFIG_FILE'] = path
            f.app.config.pop('SQL_READ_SERVICE', None)
            with patch.dict(os.environ, {'FLAREBO_LAB': '0'}), \
                 patch.object(socket, 'create_connection', original_create), \
                 patch.object(socket.socket, 'connect', lab_connect):
                response = fixture.owner_client.get('/dashboard/databases/' + ident + '/tables', headers=f.H)
            self.assertEqual(response.status_code, 200)
            self.assertIn('synthetic_records', [x['name'] for x in response.get_json()['tables']])
            with f.app.app_context(), f.clients.connect() as db:
                events = db.execute('SELECT action,detail FROM database_audit WHERE database_id=?', (ident,)).fetchall()
            self.assertTrue(any('list_tables' in x['action'] and 'outcome=success' in x['detail'] for x in events))
        finally:
            os.unlink(path)
            f.app.config.pop('SQL_READ_PROVIDER', None)
            f.app.config.pop('SQL_READ_CONFIG_FILE', None)
