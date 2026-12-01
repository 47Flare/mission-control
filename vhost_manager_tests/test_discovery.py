from __future__ import annotations

import json
import socket
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch

from vhost_manager import ConfigSnapshot, DiscoveryEngine, SnapshotFile
from vhost_manager.snapshot import SnapshotError, validate_snapshot

FIXTURES = Path(__file__).parent / "fixtures"


class FakeProvider:
    def __init__(self, snapshots):
        self.snapshots = snapshots
        self.calls = []

    def read_snapshot(self, server_ref, config_format):
        self.calls.append((server_ref, config_format))
        snapshot = self.snapshots[config_format]
        if snapshot.server_ref != server_ref:
            raise RuntimeError("provider scope changed")
        return snapshot


def snapshot(fmt, files, *, server="server-demo", snapshot_id="snapshot-1", provider="fixture"):
    return ConfigSnapshot(snapshot_id, server, provider, fmt, "2026-12-01T10:00:00Z",
                          tuple(SnapshotFile(path, content) for path, content in files.items()))


def fixture_text(path):
    return path.read_text(encoding="utf-8")


class DiscoveryTests(unittest.TestCase):
    def test_caddy_imports_aliases_static_proxy_and_redirect(self):
        provider = FakeProvider({"caddyfile": snapshot("caddyfile", {
            "/etc/caddy/Caddyfile": fixture_text(FIXTURES / "caddy" / "Caddyfile"),
            "/etc/caddy/sites/site.caddy": fixture_text(FIXTURES / "caddy" / "site.caddy"),
        })})
        result = DiscoveryEngine(provider).discover("server-demo", formats=("caddyfile",))
        self.assertEqual(len(result.virtual_hosts), 3)
        names = {name.value for host in result.virtual_hosts for name in host.names}
        self.assertTrue({"example.test", "www.example.test", "*.static.test", "redirect.test"}.issubset(names))
        app = next(host for host in result.virtual_hosts if "example.test" in {name.value for name in host.names})
        self.assertEqual(app.upstreams[0].destination, "127.0.0.1")
        self.assertTrue(app.upstreams[0].conditional)
        self.assertTrue(app.tls_configured)
        self.assertEqual(app.tls_reference, "caddy-tls-directive")
        self.assertEqual(app.roots[0].path, "/srv/www/example")
        static = next(host for host in result.virtual_hosts if "*.static.test" in {name.value for name in host.names})
        self.assertEqual(static.roots[0].path, "/srv/static/{http.request.host}")
        self.assertTrue(static.roots[0].dynamic)
        redirect = next(host for host in result.virtual_hosts if "redirect.test" in {name.value for name in host.names})
        self.assertEqual(redirect.redirects, ("https://example.test/",))
        self.assertIn("/etc/caddy/sites/site.caddy", result.provenance.source_files)

    def test_nginx_multi_upstream_fpm_versions_and_caddy_to_nginx_chain(self):
        provider = FakeProvider({
            "caddyfile": snapshot("caddyfile", {
                "/etc/caddy/Caddyfile": "app.test { reverse_proxy 127.0.0.1:8080 }\n",
            }),
            "nginx": snapshot("nginx", {
                "/etc/nginx/nginx.conf": fixture_text(FIXTURES / "nginx" / "nginx.conf"),
                "/etc/nginx/sites-enabled/app.conf": fixture_text(FIXTURES / "nginx" / "site.conf"),
            }),
            "phpfpm": snapshot("phpfpm", {
                "/etc/php/8.2/fpm/pool.d/site.conf": "[site]\nuser = web\ngroup = web\nlisten = /run/php/php8.2-fpm-site.sock\npm = dynamic\npm.max_children = 12\nenv[DB_PASSWORD] = should-not-escape\n",
                "/etc/php/8.1/fpm/pool.d/legacy.conf": "[legacy]\nlisten = 127.0.0.1:9001\nuser = legacy\n",
            }),
        })
        result = DiscoveryEngine(provider).discover("server-demo", formats=("caddyfile", "nginx", "phpfpm"))
        by_type = {host.server_type: host for host in result.virtual_hosts}
        caddy = by_type["caddy"]
        nginx = by_type["nginx"]
        self.assertEqual(caddy.names[0].value, "app.test")
        self.assertEqual(caddy.upstreams[0].destination, "127.0.0.1")
        self.assertEqual(len([r for r in result.relations if r.relation == "routes_to_vhost" and r.state == "resolved"]), 1)
        self.assertEqual(len(nginx.upstreams), 3)  # two upstream members plus one PHP-FPM socket
        self.assertEqual({runtime.version for runtime in result.runtimes}, {"8.1", "8.2"})
        self.assertEqual([runtime.version for runtime in nginx.runtimes], ["8.2"])
        self.assertIn("/srv/assets/", [item.path for item in nginx.roots])
        self.assertIn("/srv/www/app", [item.path for item in nginx.roots])
        self.assertTrue(any(relation.relation == "uses_runtime" and relation.state == "resolved"
                            for relation in result.relations))
        serialized = repr(result)
        self.assertNotIn("should-not-escape", serialized)

    def test_apache_virtualhost_alias_proxy_fpm_and_tls(self):
        config = """Listen 443
<VirtualHost *:443>
  ServerName apache.test
  ServerAlias www.apache.test *.alt.test
  DocumentRoot /srv/apache/site
  SSLEngine on
  ProxyPass /api http://127.0.0.1:9100/
  <FilesMatch "\\.php$">
    SetHandler "proxy:unix:/run/php/php8.2-fpm.sock|fcgi://localhost"
  </FilesMatch>
</VirtualHost>
"""
        result = DiscoveryEngine(FakeProvider({"apache": snapshot("apache", {
            "/etc/apache2/apache2.conf": "IncludeOptional /etc/apache2/sites-enabled/*.conf\n",
            "/etc/apache2/sites-enabled/site.conf": config,
        })})).discover("server-demo", formats=("apache",))
        self.assertEqual(len(result.virtual_hosts), 1)
        host = result.virtual_hosts[0]
        self.assertEqual({name.value for name in host.names}, {"apache.test", "www.apache.test", "*.alt.test"})
        self.assertTrue(host.tls_configured)
        self.assertEqual(host.tls_reference, "apache-ssl-directive")
        self.assertEqual(host.roots[0].path, "/srv/apache/site")
        self.assertEqual(host.upstreams[0].destination, "127.0.0.1")
        self.assertEqual(host.upstreams[0].scheme, "http")
        self.assertEqual(host.upstreams[1].scheme, "fastcgi")

    def test_fingerprint_is_deterministic_and_changes_with_content(self):
        files = {"/etc/nginx/nginx.conf": "http { server { listen 80; server_name x.test; } }"}
        first = DiscoveryEngine(FakeProvider({"nginx": snapshot("nginx", files)})).discover("server-demo", formats=("nginx",))
        second = DiscoveryEngine(FakeProvider({"nginx": snapshot("nginx", dict(reversed(list(files.items()))))})).discover("server-demo", formats=("nginx",))
        changed = DiscoveryEngine(FakeProvider({"nginx": snapshot("nginx", {next(iter(files)): files[next(iter(files))] + "\n# changed"})})).discover("server-demo", formats=("nginx",))
        self.assertEqual(first.fingerprint, second.fingerprint)
        self.assertNotEqual(first.fingerprint, changed.fingerprint)
        self.assertEqual(len(first.fingerprint), 64)

    def test_include_cycle_and_unavailable_include_are_diagnostics(self):
        provider = FakeProvider({"caddyfile": snapshot("caddyfile", {
            "/etc/caddy/Caddyfile": "import /etc/caddy/a.caddy\n",
            "/etc/caddy/a.caddy": "import /etc/caddy/b.caddy\n",
            "/etc/caddy/b.caddy": "import /etc/caddy/a.caddy\nmissing.test { reverse_proxy 127.0.0.1:8181 }\n",
        })})
        result = DiscoveryEngine(provider).discover("server-demo", formats=("caddyfile",))
        codes = {item.code for item in result.diagnostics}
        self.assertIn("include_cycle", codes)
        self.assertEqual(len(result.virtual_hosts), 1)

    def test_include_traversal_and_depth_limit_are_explicit(self):
        files = {"/etc/caddy/Caddyfile": "import /etc/caddy/../outside.caddy\n"}
        result = DiscoveryEngine(FakeProvider({"caddyfile": snapshot("caddyfile", files)})).discover("server-demo", formats=("caddyfile",))
        self.assertIn("include_path_rejected", {item.code for item in result.diagnostics})

        chain = {"/etc/caddy/Caddyfile": "import /etc/caddy/0.caddy\n"}
        for index in range(35):
            next_line = f"import /etc/caddy/{index + 1}.caddy\n" if index < 34 else "leaf.test { root * /srv/leaf }\n"
            chain[f"/etc/caddy/{index}.caddy"] = next_line
        deep = DiscoveryEngine(FakeProvider({"caddyfile": snapshot("caddyfile", chain)})).discover("server-demo", formats=("caddyfile",))
        self.assertIn("include_depth_exceeded", {item.code for item in deep.diagnostics})

    def test_unresolved_upstream_and_cycle_are_not_fabricated(self):
        config = """http {
 server { listen 127.0.0.1:9001; server_name a.test; location / { proxy_pass http://127.0.0.1:9002; } }
 server { listen 127.0.0.1:9002; server_name b.test; location / { proxy_pass http://127.0.0.1:9001; } }
 server { listen 127.0.0.1:9003; server_name c.test; location / { proxy_pass http://missing_backend; } }
}
"""
        result = DiscoveryEngine(FakeProvider({"nginx": snapshot("nginx", {"/etc/nginx/nginx.conf": config})})).discover("server-demo", formats=("nginx",))
        self.assertIn("routing_cycle_detected", {item.code for item in result.diagnostics})
        self.assertTrue(any(item.code == "upstream_reference_unresolved" for item in result.diagnostics))
        by_name = {host.names[0].value: host.id for host in result.virtual_hosts}
        cycle_ids = {by_name["a.test"], by_name["b.test"]}
        cycle_relations = [item for item in result.relations if item.relation == "routes_to_vhost"]
        self.assertTrue(all(item.state == "inconclusive" for item in cycle_relations
                            if item.source_id in cycle_ids))
        self.assertTrue(any(item.state == "unresolved" for item in cycle_relations))

    def test_malformed_and_unsupported_paths_fail_closed(self):
        malformed = "http { server { listen 80; server_name broken.test;\n"
        result = DiscoveryEngine(FakeProvider({"nginx": snapshot("nginx", {"/etc/nginx/nginx.conf": malformed})})).discover("server-demo", formats=("nginx",))
        self.assertIn("syntax_unclosed_block", {item.code for item in result.diagnostics})
        with self.assertRaises(SnapshotError):
            validate_snapshot(snapshot("nginx", {"/etc/nginx/../secret": "http {}"}))
        with self.assertRaises(SnapshotError):
            validate_snapshot(snapshot("nginx", {"/etc/nginx/site.conf": "x" * (1_048_577)}))

    def test_nested_blocks_and_resource_limits_fail_safely(self):
        deep_config = "http { server { " + ("x { " * 70) + ("} " * 70) + "} }"
        result = DiscoveryEngine(FakeProvider({"nginx": snapshot("nginx", {"/etc/nginx/nginx.conf": deep_config})})).discover("server-demo", formats=("nginx",))
        self.assertIn("syntax_nesting_limit_exceeded", {item.code for item in result.diagnostics})
        with self.assertRaises(SnapshotError):
            validate_snapshot(snapshot("nginx", {f"/etc/nginx/{index}.conf": "" for index in range(257)}))

    def test_secrets_and_raw_invalid_upstreams_never_enter_result(self):
        config = """http {
 server { listen 80; server_name safe.test; location / { proxy_pass http://person:do-not-leak@upstream.test; add_header Authorization supersecret; } }
}
"""
        result = DiscoveryEngine(FakeProvider({"nginx": snapshot("nginx", {"/etc/nginx/nginx.conf": config})})).discover("server-demo", formats=("nginx",))
        encoded = json.dumps(result, default=lambda obj: obj.__dict__ if hasattr(obj, "__dict__") else str(obj))
        self.assertNotIn("do-not-leak", encoded)
        self.assertNotIn("supersecret", encoded)
        self.assertIn("upstream_unresolved", {item.code for item in result.diagnostics})

    def test_snapshot_identity_mismatch_is_rejected(self):
        provider = FakeProvider({"nginx": snapshot("nginx", {"/etc/nginx/nginx.conf": "http {}"}, server="other")})
        result = DiscoveryEngine(provider).discover("server-demo", formats=("nginx",))
        self.assertFalse(result.virtual_hosts)
        self.assertIn("snapshot_provider_unavailable", {item.code for item in result.diagnostics})

    def test_provider_is_called_only_for_requested_config_formats(self):
        provider = FakeProvider({"apache": snapshot("apache", {"/etc/apache2/apache2.conf": ""})})
        DiscoveryEngine(provider).discover("server-demo", formats=("apache",))
        self.assertEqual(provider.calls, [("server-demo", "apache")])

    def test_discovery_has_no_network_or_process_side_effects(self):
        provider = FakeProvider({"nginx": snapshot("nginx", {"/etc/nginx/nginx.conf": "http { server { listen 80; server_name static.test; root /srv/static; } }"})})
        with patch.object(socket, "socket", side_effect=AssertionError("network call")), \
             patch.object(subprocess, "Popen", side_effect=AssertionError("process call")):
            result = DiscoveryEngine(provider).discover("server-demo", formats=("nginx",))
        self.assertEqual(len(result.virtual_hosts), 1)
        self.assertEqual(result.virtual_hosts[0].roots[0].path, "/srv/static")


if __name__ == "__main__":
    unittest.main()
