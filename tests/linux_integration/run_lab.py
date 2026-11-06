"""WIP synthetic Linux lab launcher. Never use with real data."""
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import requests

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent

def port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]

def main():
    if not sys.platform.startswith('linux'):
        raise SystemExit('This laboratory requires Linux')
    processes = []
    with tempfile.TemporaryDirectory(prefix='filer-lab-') as temp:
        base = Path(temp)
        cert, keyfile = base / 'cert.pem', base / 'tls.key'
        env = dict(os.environ, PYTHONPATH=os.pathsep.join((str(ROOT), str(ROOT / 'tests'))), FLAREBO_LAB='1')
        try:
            subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=localhost', '-addext', 'subjectAltName=IP:127.0.0.1', '-keyout', str(keyfile), '-out', str(cert)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            agents = {}
            for n in (1, 2):
                ident = str(n) * 32
                site, state = base / ('site' + str(n)), base / ('state' + str(n))
                site.mkdir(mode=0o700); state.mkdir(mode=0o700)
                content = ('synthetic hosting ' + str(n)).encode()
                (site / 'hello.txt').write_bytes(content)
                manifest = state / 'manifest.json'
                manifest.write_text(json.dumps({'hello.txt': hashlib.sha256(content).hexdigest()}))
                secret, agent_port = secrets.token_hex(32), port()
                agent_env = dict(env, FM_HOSTING_ID=ident, FM_KEY_HEX=secret, FM_ROOT=str(site), FM_AUDIT=str(state / 'audit'), FM_MANIFEST=str(manifest), FM_NONCE_DB=str(state / 'nonce.sqlite'), FM_TLS_CERT=str(cert), FM_TLS_KEY=str(keyfile), FM_PORT=str(agent_port))
                processes.append(subprocess.Popen([sys.executable, str(HERE / 'agent_server.py')], env=agent_env))
                agents[ident] = {'endpoint': 'https://127.0.0.1:%d/v1/files' % agent_port, 'key': secret}
            config = base / 'dashboard.json'; config.write_text(json.dumps({'agents': agents, 'ca_bundle': str(cert)}))
            dashboard_port = port()
            processes.append(subprocess.Popen([sys.executable, str(HERE / 'dashboard_server.py')], env=dict(env, FM_REPO_ROOT=str(ROOT), FM_DASHBOARD_CONFIG=str(config), FM_DASHBOARD_PORT=str(dashboard_port))))
            url = 'http://127.0.0.1:%d' % dashboard_port
            session = requests.Session(); session.trust_env = False
            for _ in range(100):
                if any(p.poll() is not None for p in processes):
                    raise RuntimeError('laboratory process exited')
                try:
                    if session.get(url + '/__lab/health', headers={'X-Flarebo-Proxy': 'fixture-proxy'}, timeout=1).status_code == 200: break
                except requests.RequestException: pass
                time.sleep(.1)
            else: raise RuntimeError('dashboard did not start')
            print('PASS dashboard health')
            print('NOT IMPLEMENTED: authenticated dashboard navigation, isolation, revocation, HMAC replay, race and network failure scenarios')
            return 1
        finally:
            for p in reversed(processes): p.terminate()
            for p in reversed(processes):
                try: p.wait(timeout=5)
                except subprocess.TimeoutExpired: p.kill(); p.wait()

if __name__ == '__main__':
    sys.exit(main())
