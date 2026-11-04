# Local safeguard: the published legacy service probes real systems.
import os
if os.environ.get('FLAREBO_LAB') == '1':
    raise RuntimeError('Legacy production connectivity probe is disabled in the lab')
from http.server import BaseHTTPRequestHandler, HTTPServer
from html import escape
import socket

SERVICES = [
    ("Alojamento partilhado", "192.168.1.101", 22),
    ("MariaDB", "10.50.0.10", 3306),
    ("Servidor de email", "192.168.1.200", 22),
]

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/":
            self.send_error(404)
            return
        rows = []
        for name, host, port in SERVICES:
            try:
                with socket.create_connection((host, port), timeout=2):
                    state = "Porta acessível"
            except OSError:
                state = "Sem resposta"
            rows.append("<li><strong>" + escape(name) + "</strong><span>" + state + "</span></li>")
        html = """<!doctype html><html lang="pt-PT"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>47Flare · Administração</title><style>
*{box-sizing:border-box}body{margin:0;background:#081311;color:#edf7f4;font:16px system-ui,sans-serif}
main{max-width:920px;margin:auto;padding:clamp(24px,6vw,64px)}small{color:#75d4c8;text-transform:uppercase;letter-spacing:.12em}
h1{font-size:clamp(2rem,6vw,3.5rem);margin:.4em 0}p{color:#b8cbc6;line-height:1.6}
ul{list-style:none;padding:0;display:grid;gap:12px}li{display:flex;justify-content:space-between;gap:16px;flex-wrap:wrap;padding:20px;border:1px solid #28423c;border-radius:16px;background:#101f1c}li span{color:#9fe3c9}</style>
<main><small>47Flare · Administração</small><h1>Estado da infraestrutura</h1><p>Verificação de conectividade entre o BO e os serviços. O resultado indica se a porta responde neste momento.</p><ul>""" + "".join(rows) + """</ul><p>Clientes, backups e gestão de alojamento serão adicionados em etapas.</p></main></html>"""
        data = html.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
    def log_message(self, format, *args):
        pass

HTTPServer(("127.0.0.1", 8765), Handler).serve_forever()
