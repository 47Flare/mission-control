"""Loopback-only HTTPS edge used by the disposable Host Lifecycle CT test.

It is not a production proxy: only two fixed GET paths reach the real local
Core health and discovery endpoints. It never accepts query parameters or
forwards request headers, cookies, credentials, or bodies.
"""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ssl
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


_ROUTES = {
    ("mc.47flare.com", "/core/health"),
    ("core.47flare.com", "/core/health"),
    ("mc.47flare.com", "/.well-known/oauth-authorization-server"),
}


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, _format, *args):
        return

    def do_GET(self):
        host = self.headers.get("Host", "").split(":", 1)[0].lower()
        if self.path not in {path for route_host, path in _ROUTES if route_host == host}:
            self.send_error(404)
            return
        if "?" in self.path or self.headers.get("Content-Length", "0") != "0":
            self.send_error(400)
            return
        try:
            with urlopen(Request("http://127.0.0.1:18770" + self.path,
                                 method="GET", headers={"Host": host}), timeout=3) as response:
                status, content_type, body = response.status, response.headers.get(
                    "Content-Type", "application/octet-stream"), response.read(64 * 1024 + 1)
        except HTTPError as exc:
            status, content_type, body = exc.code, "application/octet-stream", b""
        except (OSError, URLError):
            status, content_type, body = 503, "application/octet-stream", b""
        if len(body) > 64 * 1024:
            status, content_type, body = 502, "application/octet-stream", b""
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)


def main():
    server = ThreadingHTTPServer(("127.0.0.1", 443), _Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain("/etc/47flare/host-lifecycle/lab-edge.pem",
                            "/etc/47flare/host-lifecycle/lab-edge.key")
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
