"""Standalone Filer UI tests; all identities and file metadata are synthetic."""
import ast
import inspect
import os
import socket
import subprocess
import unittest
from unittest.mock import patch

import test_panel as panel
from file_manager_lab import CLIENT_A, CLIENT_B, HOSTING_A, HOSTING_B, create_lab_app


class FileManagerLabTests(unittest.TestCase):
    def setUp(self):
        self.app = create_lab_app()
        self.app.config['TESTING'] = True
        self.client = self.app.test_client()

    def select_context(self, user_id, owner_id, access_id):
        with self.client.session_transaction() as state:
            state.update({'lab_user_id': user_id,
                          'lab_context_client_id': owner_id,
                          'lab_access_client_id': access_id})

    def test_root_navigation_is_scoped_to_synthetic_assignment(self):
        self.select_context('owner-a', CLIENT_A, CLIENT_A)
        response = self.client.get('/lab/files')
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'site-a.synthetic.invalid', response.data)
        self.assertNotIn(b'site-b.synthetic.invalid', response.data)
        self.assertIn(b'Laborat', response.data)
        self.assertIn(b'n\xc3\xa3o acede a ficheiros reais', response.data.lower())

    def test_directory_navigation_search_and_metadata(self):
        self.select_context('owner-a', CLIENT_A, CLIENT_A)
        root = self.client.get(f'/lab/files/{HOSTING_A}')
        self.assertEqual(root.status_code, 200)
        self.assertIn(b'wp-content', root.data)
        content = self.client.get(f'/lab/files/{HOSTING_A}?path=wp-content/themes/synthetic-theme')
        self.assertEqual(content.status_code, 200)
        self.assertIn(b'style.css', content.data)
        self.assertIn(b'Ficheiro: style.css', content.data)
        self.assertIn(b'bytes', content.data)
        searched = self.client.get(f'/lab/files/{HOSTING_A}?path=wp-content/themes/synthetic-theme&q=style')
        self.assertEqual(searched.status_code, 200)
        self.assertIn(b'style.css', searched.data)
        self.assertNotIn(b'readme.txt', searched.data)

    def test_empty_search_and_directory_states(self):
        self.select_context('owner-a', CLIENT_A, CLIENT_A)
        no_match = self.client.get(f'/lab/files/{HOSTING_A}?path=wp-content&q=not-present')
        self.assertEqual(no_match.status_code, 200)
        self.assertIn('Não foram encontrados nomes correspondentes.'.encode(), no_match.data)
        empty = self.client.get(f'/lab/files/{HOSTING_A}?path=wp-content/empty')
        self.assertEqual(empty.status_code, 200)
        self.assertIn('Esta pasta sintética está vazia.'.encode(), empty.data)

    def test_unavailable_state_is_clear_and_fail_closed(self):
        self.select_context('owner-a', CLIENT_A, CLIENT_A)
        self.app.config['FILER_LAB_UNAVAILABLE'] = True
        response = self.client.get('/lab/files')
        self.assertEqual(response.status_code, 503)
        self.assertIn(b'Nenhum agente foi iniciado', response.data)
        self.assertIn('não houve tentativa de ligação'.encode(), response.data)

    def test_template_escapes_untrusted_display_text(self):
        self.select_context('owner-a', CLIENT_A, CLIENT_A)
        self.app.config['FILER_LAB_STATE']['hostings'][HOSTING_A]['domain'] = '<script>alert(1)</script>.invalid'
        response = self.client.get('/lab/files')
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'&lt;script&gt;alert(1)&lt;/script&gt;.invalid', response.data)
        self.assertNotIn(b'<script>alert(1)</script>', response.data)

    def test_preview_and_download_use_synthetic_service_contract(self):
        self.select_context('owner-a', CLIENT_A, CLIENT_A)
        path = 'wp-content/themes/synthetic-theme/style.css'
        preview = self.client.get(f'/lab/files/{HOSTING_A}/content', query_string={
            'path': path, 'mode': 'preview', 'lang': 'en'})
        self.assertEqual(preview.status_code, 200)
        self.assertIn(b'Synthetic theme stylesheet.', preview.data)
        self.assertIn(b'html lang="en"', preview.data)
        self.assertIn('sandbox', preview.headers['Content-Security-Policy'])
        download = self.client.get(f'/lab/files/{HOSTING_A}/content', query_string={'path': path})
        self.assertEqual(download.status_code, 200)
        self.assertEqual(download.data, b'/* Synthetic theme stylesheet. */')
        self.assertIn('attachment;', download.headers['Content-Disposition'])

    def test_missing_context_and_ungranted_account_fail_closed(self):
        self.assertEqual(self.client.get('/lab/files').status_code, 403)
        self.select_context('no-files', CLIENT_A, CLIENT_A)
        self.assertEqual(self.client.get(f'/lab/files/{HOSTING_A}').status_code, 403)
        self.select_context('owner-a', CLIENT_A, 'browser-selected-account')
        self.assertEqual(self.client.get(f'/lab/files/{HOSTING_A}').status_code, 403)

    def test_other_client_cannot_list_or_open_another_hosting(self):
        self.select_context('owner-b', CLIENT_B, CLIENT_B)
        index = self.client.get('/lab/files')
        self.assertEqual(index.status_code, 200)
        self.assertIn(b'site-b.synthetic.invalid', index.data)
        self.assertNotIn(b'site-a.synthetic.invalid', index.data)
        self.assertEqual(self.client.get(f'/lab/files/{HOSTING_A}').status_code, 404)
        self.assertEqual(self.client.get(f'/lab/files/{HOSTING_B}').status_code, 200)

    def test_delegation_is_explicit_and_revocation_takes_effect(self):
        self.select_context('delegate-b', CLIENT_A, CLIENT_B)
        self.assertEqual(self.client.get(f'/lab/files/{HOSTING_A}').status_code, 200)
        self.app.config['FILER_LAB_STATE']['delegations'].remove((CLIENT_A, CLIENT_B))
        self.assertEqual(self.client.get(f'/lab/files/{HOSTING_A}').status_code, 403)

    def test_hosting_transfer_removes_previous_owner_access(self):
        self.select_context('owner-a', CLIENT_A, CLIENT_A)
        self.assertEqual(self.client.get(f'/lab/files/{HOSTING_A}').status_code, 200)
        self.app.config['FILER_LAB_STATE']['assignments'][HOSTING_A] = CLIENT_B
        self.assertEqual(self.client.get(f'/lab/files/{HOSTING_A}').status_code, 404)
        self.assertEqual(self.client.get('/lab/files').status_code, 200)
        self.assertNotIn(b'site-a.synthetic.invalid', self.client.get('/lab/files').data)

    def test_traversal_absolute_paths_and_symlink_markers_are_refused(self):
        self.select_context('owner-a', CLIENT_A, CLIENT_A)
        for path in ('../etc/passwd', '/etc/passwd', 'wp-content/themes/synthetic-theme/shortcut'):
            with self.subTest(path=path):
                response = self.client.get(f'/lab/files/{HOSTING_A}', query_string={'path': path})
                self.assertEqual(response.status_code, 404)
                self.assertNotIn(b'outside', response.data)
        root = self.client.get(f'/lab/files/{HOSTING_A}?path=wp-content/themes/synthetic-theme')
        self.assertNotIn(b'shortcut', root.data)

    def test_only_read_only_get_routes_exist(self):
        self.select_context('owner-a', CLIENT_A, CLIENT_A)
        for method, path in (
            ('post', f'/lab/files/{HOSTING_A}'),
            ('post', f'/lab/files/{HOSTING_A}/upload'),
            ('put', f'/lab/files/{HOSTING_A}'),
            ('delete', f'/lab/files/{HOSTING_A}'),
        ):
            response = getattr(self.client, method)(path)
            self.assertIn(response.status_code, (404, 405))
        rules = [rule for rule in self.app.url_map.iter_rules() if rule.rule.startswith('/lab/files')]
        self.assertEqual(len(rules), 3)
        self.assertTrue(all(rule.methods <= {'GET', 'HEAD', 'OPTIONS'} for rule in rules))

    def test_lab_blueprint_is_not_registered_in_main_application(self):
        rules = {rule.rule for rule in panel.app.url_map.iter_rules()}
        self.assertFalse(any(rule.startswith('/lab/files') for rule in rules))
        self.assertTrue(any(rule.rule.startswith('/lab/files') for rule in self.app.url_map.iter_rules()))

    def test_requests_do_not_start_processes_or_connect_to_services(self):
        self.select_context('owner-a', CLIENT_A, CLIENT_A)
        with (
            patch.object(subprocess, 'Popen', side_effect=AssertionError('external process attempted')),
            patch.object(subprocess, 'run', side_effect=AssertionError('external process attempted')),
            patch.object(os, 'system', side_effect=AssertionError('shell attempted')),
            patch.object(socket, 'create_connection', side_effect=AssertionError('network attempted')),
        ):
            response = self.client.get(f'/lab/files/{HOSTING_A}')
        self.assertEqual(response.status_code, 200)

    def test_lab_module_has_no_filesystem_or_process_transport_imports(self):
        source = inspect.getsource(__import__('file_manager_lab'))
        tree = ast.parse(source)
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split('.')[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split('.')[0])
        self.assertFalse(imported & {'os', 'pathlib', 'subprocess', 'socket', 'requests', 'shutil'})


if __name__ == '__main__':
    unittest.main(verbosity=2)
