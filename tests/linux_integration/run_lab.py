"""WIP synthetic Linux lab launcher. Never use with real data."""
import hashlib
import json
import os
import pwd
import base64
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import requests
import threading
import sqlite3

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent

def port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]

def main():
    if not sys.platform.startswith('linux'):
        raise SystemExit('This laboratory requires Linux')
    if os.geteuid() != 0:
        raise SystemExit('Run only inside the disposable lab as root; agents drop privileges')
    identities = [pwd.getpwnam('filer-agent-a'), pwd.getpwnam('filer-agent-b')]
    if any(x.pw_uid == 0 for x in identities) or identities[0].pw_uid == identities[1].pw_uid:
        raise SystemExit('Distinct non-root identities required')
    processes = []
    with tempfile.TemporaryDirectory(prefix='filer-lab-') as temp:
        base = Path(temp)
        base.chmod(0o711)
        env = dict(os.environ, PYTHONPATH=os.pathsep.join((str(ROOT), str(ROOT / 'tests'))), FLAREBO_LAB='1')
        try:
            outside = base / 'outside'; outside.mkdir(mode=0o755)
            (outside / 'external.txt').write_bytes(b'external synthetic marker')
            (outside / 'external.txt').chmod(0o644)
            agents = {}
            agent_processes = []
            agent_envs = []
            for n in (1, 2):
                ident = str(n) * 32
                site, state = base / ('site' + str(n)), base / ('state' + str(n))
                site.mkdir(mode=0o700); state.mkdir(mode=0o700)
                (site / 'wp-content').mkdir(mode=0o700)
                ident_user = identities[n-1]
                cert, keyfile = base / ('cert%d.pem' % n), state / 'tls.key'
                subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=localhost', '-addext', 'subjectAltName=IP:127.0.0.1', '-keyout', str(keyfile), '-out', str(cert)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                cert.chmod(0o644); keyfile.chmod(0o600)
                os.chown(keyfile, ident_user.pw_uid, ident_user.pw_gid)
                os.chown(site, ident_user.pw_uid, ident_user.pw_gid); os.chown(state, ident_user.pw_uid, ident_user.pw_gid)
                content = ('synthetic hosting ' + str(n)).encode()
                (site / 'wp-content' / 'dynamic.txt').write_text('dynamic synthetic v1')
                os.chown(site / 'wp-content', ident_user.pw_uid, ident_user.pw_gid)
                os.chown(site / 'wp-content' / 'dynamic.txt', ident_user.pw_uid, ident_user.pw_gid)
                (site / 'hello.txt').write_bytes(content)
                (site / 'barrier.txt').write_bytes(content)
                os.chown(site / 'barrier.txt', ident_user.pw_uid, ident_user.pw_gid)
                os.chown(site / 'hello.txt', ident_user.pw_uid, ident_user.pw_gid)
                for race in ('racechange.txt', 'racerename.txt'):
                    (site / race).write_bytes(b'A' * 131072)
                    os.chown(site / race, ident_user.pw_uid, ident_user.pw_gid)
                manifest = state / 'manifest.json'
                (site / 'external-link').symlink_to(outside / 'external.txt')
                (site / 'dir-link').symlink_to(outside, target_is_directory=True)
                (site / 'other-link').symlink_to(base / ('site%d' % (3-n)), target_is_directory=True)
                digest = hashlib.sha256(b'external synthetic marker').hexdigest()
                manifest.write_text(json.dumps({'racechange.txt': hashlib.sha256(b'A' * 131072).hexdigest(), 'racerename.txt': hashlib.sha256(b'A' * 131072).hexdigest(), 'hello.txt': hashlib.sha256(content).hexdigest(), 'barrier.txt': hashlib.sha256(content).hexdigest(), 'external-link': digest, 'dir-link/external.txt': digest, 'other-link/hello.txt': digest}))
                os.chown(manifest, ident_user.pw_uid, ident_user.pw_gid)
                secret, agent_port = secrets.token_hex(32), port()
                agent_env = dict(env, FM_HOSTING_ID=ident, FM_KEY_HEX=secret, FM_ROOT=str(site), FM_AUDIT=str(state / 'audit'), FM_MANIFEST=str(manifest), FM_NONCE_DB=str(state / 'nonce.sqlite'), FM_TLS_CERT=str(cert), FM_TLS_KEY=str(keyfile), FM_PORT=str(agent_port))
                if n == 1:
                    agent_env.update(FM_DYNAMIC_ENABLED='1', FM_DYNAMIC_PATHS=json.dumps(['']))
                    agent_env.update(FM_FAULT_INJECTION='1', FM_READ_BARRIER_DIR=str(state), FM_BARRIER_PATH='barrier.txt', FM_BARRIER_READY=str(state / 'ready'), FM_BARRIER_RELEASE=str(state / 'release'))
                agent_envs.append(agent_env)
                proc = subprocess.Popen([sys.executable, str(HERE / 'agent_server.py')], env=agent_env, user=ident_user.pw_uid, group=ident_user.pw_gid, extra_groups=[], close_fds=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                processes.append(proc); agent_processes.append(proc)
                agents[ident] = {'endpoint': 'https://127.0.0.1:%d/v1/files' % agent_port, 'key': secret, 'ca_bundle': str(cert)}
            config = base / 'dashboard.json'; config.write_text(json.dumps({'agents': agents}))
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
            print('PASS dashboard health', flush=True)
            headers = {'X-Flarebo-Proxy': 'fixture-proxy'}
            def check(name, condition):
                if not condition:
                    raise AssertionError('FAIL ' + name)
                print('PASS ' + name, flush=True)
            for idx, proc in enumerate(agent_processes):
                fields = dict(line.split(':', 1) for line in Path('/proc/%d/status' % proc.pid).read_text().splitlines() if ':' in line)
                check('agent %d uid' % (idx+1), all(int(v) == identities[idx].pw_uid for v in fields['Uid'].split()))
                check('agent %d gid' % (idx+1), all(int(v) == identities[idx].pw_gid for v in fields['Gid'].split()))
                check('agent %d groups/capabilities' % (idx+1), not fields['Groups'].strip() and int(fields['CapEff'],16) == 0)
                for target in (1,2):
                    path = str(base / ('site%d' % target) / 'hello.txt')
                    probe = subprocess.run([sys.executable, '-c', 'import pathlib,sys; pathlib.Path(sys.argv[1]).read_bytes()', path], user=identities[idx].pw_uid, group=identities[idx].pw_gid, extra_groups=[], close_fds=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    check('agent %d OS read site %d' % (idx+1,target), (probe.returncode == 0) == (idx+1 == target))
            for idx, proc in enumerate(agent_processes):
                descriptors = list(Path('/proc/%d/fd' % proc.pid).iterdir())
                targets = [os.readlink(fd) for fd in descriptors]
                own = str(base / ('site%d' % (idx+1)))
                other = str(base / ('site%d' % (2-idx)))
                check('agent %d file descriptors exclude other root' % (idx+1), not any(t == other or t.startswith(other + '/') for t in targets))
                check('agent %d standard descriptors are devnull' % (idx+1), all(os.readlink('/proc/%d/fd/%d' % (proc.pid, fd)) == '/dev/null' for fd in (0,1,2)))
                check('agent %d no unexpected file descriptors' % (idx+1), all(fd.name in ('0','1','2') or t == own or t.startswith(str(base / ('state%d' % (idx+1))) + '/') or t.startswith('socket:[') for fd,t in zip(descriptors,targets)))
            for idx in (0, 1):
                for target in (0, 1):
                    keypath = str(base / ('state%d' % (target+1)) / 'tls.key')
                    probe = subprocess.run([sys.executable, '-c', 'import pathlib,sys; pathlib.Path(sys.argv[1]).read_bytes()', keypath], user=identities[idx].pw_uid, group=identities[idx].pw_gid, extra_groups=[], close_fds=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    check('agent %d TLS key %d isolation' % (idx+1,target+1), (probe.returncode == 0) == (idx == target))
            check('independent HMAC keys', agents['1'*32]['key'] != agents['2'*32]['key'])
            check('session A', session.get(url + '/__lab/session/client-a', headers=headers, timeout=5).status_code == 200)
            one, two = '1' * 32, '2' * 32
            listing = session.get(url + '/dashboard/client/files/' + one, headers=headers, timeout=10)
            check('listing', listing.status_code == 200 and b'hello.txt' in listing.content)
            dynamic_list = session.get(url + '/dashboard/client/files/' + one, params={'path':'wp-content'}, headers=headers, timeout=10)
            check('dynamic dashboard navigation', dynamic_list.status_code == 200 and b'dynamic.txt' in dynamic_list.content)
            preview = session.get(url + '/dashboard/client/files/' + one + '/content', params={'path':'wp-content/dynamic.txt','mode':'preview'}, headers=headers, timeout=10)
            check('dynamic dashboard preview', preview.status_code == 200 and b'dynamic synthetic v1' in preview.content)
            dynamic_file = base / 'site1' / 'wp-content' / 'dynamic.txt'
            dynamic_file.write_text('dynamic synthetic v2')
            download = session.get(url + '/dashboard/client/files/' + one + '/content', params={'path':'wp-content/dynamic.txt'}, headers=headers, timeout=10)
            check('dynamic dashboard download updated version', download.status_code == 200 and download.content == b'dynamic synthetic v2')
            content = session.get(url + '/dashboard/client/files/' + one + '/content', params={'path': 'hello.txt'}, headers=headers, timeout=10)
            check('download', content.status_code == 200 and content.content == b'synthetic hosting 1')
            check('cross hosting denied', session.get(url + '/dashboard/client/files/' + two, headers=headers, timeout=5).status_code in (403, 404))
            def concurrent_read(path, change):
                result = []
                thread = threading.Thread(target=lambda: result.append(requests.get(url + '/dashboard/client/files/' + one + '/content', params={'path':path}, headers=dict(headers, Cookie='; '.join(k+'='+v for k,v in session.cookies.items())), timeout=15)))
                thread.start()
                ready = base / 'state1' / (path + '.ready')
                deadline = time.monotonic() + 8
                while not ready.exists() and time.monotonic() < deadline: time.sleep(.01)
                check(path + ' real read paused after first chunk', ready.exists())
                change(base / 'site1' / path)
                (base / 'state1' / (path + '.release')).touch()
                thread.join(15)
                check(path + ' request finished', not thread.is_alive() and len(result) == 1)
                return result[0]
            def modify(path):
                with path.open('r+b') as out:
                    out.seek(65536); out.write(b'B' * 65536); out.flush(); os.fsync(out.fileno())
            modified = concurrent_read('racechange.txt', modify)
            check('in-place mutation never returns mixed bytes', modified.status_code != 200 and b'B' * 100 not in modified.content)
            def replace(path):
                replacement = path.with_name('replacement.txt'); replacement.write_bytes(b'B' * 131072); os.replace(replacement, path)
            replaced = concurrent_read('racerename.txt', replace)
            check('rename keeps opened descriptor', replaced.status_code == 200 and replaced.content == b'A' * 131072)
            parallel_path = base / 'site1' / 'racechange.txt'
            parallel_path.write_bytes(b'A' * 131072)
            for suffix in ('.ready', '.release'):
                flag = base / 'state1' / ('racechange.txt' + suffix)
                if flag.exists(): flag.unlink()
            results_parallel = []
            cookie_header = '; '.join(k+'='+v for k,v in session.cookies.items())
            def parallel_read():
                results_parallel.append(requests.get(url + '/dashboard/client/files/' + one + '/content', params={'path':'racechange.txt'}, headers=dict(headers, Cookie=cookie_header), timeout=15))
            readers = [threading.Thread(target=parallel_read) for _ in range(3)]
            for reader in readers: reader.start()
            deadline = time.monotonic() + 8
            while not (base / 'state1' / 'racechange.txt.ready').exists() and time.monotonic() < deadline: time.sleep(.01)
            check('parallel read paused inside agent', (base / 'state1' / 'racechange.txt.ready').exists())
            writer = subprocess.run([sys.executable, '-c', 'import os,sys; f=open(sys.argv[1],"r+b"); f.seek(65536); f.write(b"B"*65536); f.flush(); os.fsync(f.fileno()); f.close()', str(parallel_path)], timeout=5)
            check('independent writer completed', writer.returncode == 0)
            (base / 'state1' / 'racechange.txt.release').touch()
            for reader in readers: reader.join(15)
            check('parallel reads return approved bytes or controlled denial', all(not reader.is_alive() for reader in readers) and len(results_parallel) == 3 and all((r.status_code == 200 and r.content == b'A' * 131072) or (r.status_code == 503 and b'B' * 100 not in r.content) for r in results_parallel))
            check('revoke A', session.post(url + '/__lab/files/a/revoke', headers=headers, timeout=5).status_code == 200)
            check('revoked A denied', session.get(url + '/dashboard/client/files/' + one, headers=headers, timeout=5).status_code == 403)
            check('restore A', session.post(url + '/__lab/files/a/grant', headers=headers, timeout=5).status_code == 200)
            check('restored A works', session.get(url + '/dashboard/client/files/' + one, headers=headers, timeout=5).status_code == 200)
            result_inflight = []
            worker = threading.Thread(target=lambda: result_inflight.append(session.get(url + '/dashboard/client/files/' + one + '/content', params={'path':'barrier.txt'}, headers=headers, timeout=10)))
            worker.start()
            deadline = time.monotonic() + 5
            while not (base / 'state1' / 'ready').exists() and time.monotonic() < deadline: time.sleep(.01)
            check('inflight agent read held', (base / 'state1' / 'ready').exists())
            check('revoke during read', requests.post(url + '/__lab/files/a/revoke', headers=headers, timeout=5).status_code == 200)
            (base / 'state1' / 'release').touch()
            worker.join(10)
            check('inflight response denied', not worker.is_alive() and len(result_inflight) == 1 and result_inflight[0].status_code == 403 and b'synthetic hosting 1' not in result_inflight[0].content)
            check('restore after inflight', session.post(url + '/__lab/files/a/grant', headers=headers, timeout=5).status_code == 200)
            check('session B', session.get(url + '/__lab/session/client-b', headers=headers, timeout=5).status_code == 200)
            check('B independent access', session.get(url + '/dashboard/client/files/' + two, headers=headers, timeout=5).status_code == 200)
            check('revoke B grant', session.post(url + '/__lab/files/b/revoke', headers=headers, timeout=5).status_code == 200)
            check('missing files grant denied', session.get(url + '/dashboard/client/files/' + two, headers=headers, timeout=5).status_code == 403)
            check('restore B grant', session.post(url + '/__lab/files/b/grant', headers=headers, timeout=5).status_code == 200)
            check('delegate session', session.get(url + '/__lab/session/delegate', headers=headers, timeout=5).status_code == 200)
            check('delegated access', session.get(url + '/dashboard/client/files/' + one, headers=headers, timeout=5).status_code == 200)
            check('revoke delegation', session.post(url + '/__lab/revoke-delegation', headers=headers, timeout=5).status_code == 200)
            check('delegated access revoked', session.get(url + '/dashboard/client/files/' + one, headers=headers, timeout=5).status_code == 403)
            check('own B still works', session.get(url + '/__lab/session/client-b', headers=headers, timeout=5).status_code == 200 and session.get(url + '/dashboard/client/files/' + two, headers=headers, timeout=5).status_code == 200)
            sys.path.insert(0, str(ROOT))
            from file_transport import sign_message
            agent = agents[one]
            core_claim = {'issuer': 'mission-control-core', 'actor_type': 'user',
                          'owner_account_id': 'a' * 32, 'access_account_id': 'a' * 32,
                          'permission': 'files:view', 'delegated': False}
            payload = {'hosting_id': one, 'actor': 'user:linux-lab', 'operation': 'read',
                       'path': 'hello.txt', 'args': {}, 'authorization_context': core_claim}
            envelope = sign_message(bytes.fromhex(agent['key']), 'request', secrets.token_hex(16), payload)
            direct = requests.Session(); direct.trust_env = False
            from file_transport import verify_message
            def request_agent(ident, path):
                agent_info = agents[ident]; agent_key = bytes.fromhex(agent_info['key'])
                owner = 'a' * 32 if ident == one else 'b' * 32
                claim = {'issuer': 'mission-control-core', 'actor_type': 'user',
                         'owner_account_id': owner, 'access_account_id': owner,
                         'permission': 'files:view', 'delegated': False}
                msg = sign_message(agent_key, 'request', secrets.token_hex(16), {
                    'hosting_id': ident, 'actor': 'user:linux-lab', 'operation': 'read',
                    'path': path, 'args': {}, 'authorization_context': claim})
                response = direct.post(agent_info['endpoint'], json=msg, verify=agent_info['ca_bundle'], timeout=5)
                check('authenticated response ' + ident[0] + ' ' + path, response.status_code == 200)
                return verify_message(agent_key, response.json(), 'response', expected_nonce=msg['nonce'])
            result_b = request_agent(two, 'hello.txt')
            check('agent B reads own file', result_b['ok'] is True and base64.b64decode(result_b['result']['data']) == b'synthetic hosting 2')
            for ident in (one, two):
                for path in ('../site2/hello.txt', '/etc/passwd', '../../outside/external.txt', '%2e%2e/outside/external.txt', 'external-link', 'dir-link/external.txt', 'other-link/hello.txt'):
                    result = request_agent(ident, path)
                    check('agent ' + ident[0] + ' denies ' + path, result == {'ok': False, 'result': None})
            for ident, other in ((one,two),(two,one)):
                try:
                    direct.post(agents[ident]['endpoint'], json={}, verify=agents[other]['ca_bundle'], timeout=5)
                except requests.exceptions.SSLError:
                    print('PASS TLS substitution denied ' + ident[0], flush=True)
                else:
                    raise AssertionError('FAIL TLS substitution accepted ' + ident[0])
            bad = dict(envelope, mac='0' * 64)
            check('invalid HMAC denied', direct.post(agent['endpoint'], json=bad, verify=agent['ca_bundle'], timeout=5).status_code == 403)
            check('valid HMAC accepted', direct.post(agent['endpoint'], json=envelope, verify=agent['ca_bundle'], timeout=5).status_code == 200)
            check('nonce replay denied', direct.post(agent['endpoint'], json=envelope, verify=agent['ca_bundle'], timeout=5).status_code == 403)
            dbpath = base / 'state1' / 'nonce.sqlite'
            with sqlite3.connect(dbpath) as db:
                check('nonce persisted in database', db.execute('SELECT count(*) FROM consumed_nonces WHERE identity=? AND nonce_sha256=?', (one, hashlib.sha256(envelope['nonce'].encode()).hexdigest())).fetchone()[0] == 1)
            agent_processes[0].terminate(); agent_processes[0].wait(timeout=5)
            check('restore session A for communication test', session.get(url + '/__lab/session/client-a', headers=headers, timeout=5).status_code == 200)
            start = time.monotonic()
            unavailable_page = session.get(url + '/dashboard/client/files/' + one + '/content', params={'path': 'hello.txt'}, headers=headers, timeout=10)
            check('stopped agent returns controlled error', unavailable_page.status_code == 503 and b'synthetic hosting 1' not in unavailable_page.content and b'Traceback' not in unavailable_page.content and time.monotonic() - start < 10)
            proc = subprocess.Popen([sys.executable, str(HERE / 'agent_server.py')], env=agent_envs[0], user=identities[0].pw_uid, group=identities[0].pw_gid, extra_groups=[], close_fds=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            processes.append(proc)
            for attempt in range(50):
                try:
                    replay = direct.post(agent['endpoint'], json=envelope, verify=agent['ca_bundle'], timeout=2); break
                except requests.ConnectionError: time.sleep(.1)
            else: raise AssertionError('agent restart timed out')
            check('replay denied after restart', replay.status_code == 403)
            check('fresh request after restart', request_agent(one, 'hello.txt')['ok'] is True)
            recovered = session.get(url + '/dashboard/client/files/' + one + '/content', params={'path':'hello.txt'}, headers=headers, timeout=10)
            check('dashboard recovers after agent restart', recovered.status_code == 200 and recovered.content == b'synthetic hosting 1')
            for name in ('fault-short.txt', 'fault-signature.txt', 'fault-timeout.txt'):
                started = time.monotonic()
                response = session.get(url + '/dashboard/client/files/' + one + '/content', params={'path':name}, headers=headers, timeout=10)
                check(name + ' controlled failure', response.status_code == 503 and b'Traceback' not in response.content and b'synthetic hosting' not in response.content and time.monotonic() - started < 9)
            # The response barrier pauses after the agent has read and signed the content.
            for flag in ('ready','release'):
                flagpath = base / 'state1' / flag
                if flagpath.exists(): flagpath.unlink()
            held_result = []
            held = threading.Thread(target=lambda: held_result.append(session.get(url + '/dashboard/client/files/' + one + '/content', params={'path':'barrier.txt'}, headers=headers, timeout=10)))
            held.start(); deadline = time.monotonic() + 5
            while not (base / 'state1' / 'ready').exists() and time.monotonic() < deadline: time.sleep(.01)
            check('termination test reached real agent barrier', (base / 'state1' / 'ready').exists())
            proc.terminate(); proc.wait(timeout=5); held.join(10)
            check('terminated during read returns controlled failure', not held.is_alive() and len(held_result) == 1 and held_result[0].status_code == 503 and b'synthetic hosting' not in held_result[0].content)
            proc = subprocess.Popen([sys.executable, str(HERE / 'agent_server.py')], env=agent_envs[0], user=identities[0].pw_uid, group=identities[0].pw_gid, extra_groups=[], close_fds=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            processes.append(proc)
            for attempt in range(50):
                try:
                    if request_agent(one, 'hello.txt')['ok'] is True: break
                except requests.ConnectionError: time.sleep(.1)
            else: raise AssertionError('agent recovery timeout')
            check('dashboard operational after interrupted read', session.get(url + '/dashboard/client/files/' + one + '/content', params={'path':'hello.txt'}, headers=headers, timeout=10).content == b'synthetic hosting 1')
            dbpath.rename(dbpath.with_name('nonce.hidden'))
            unavailable = sign_message(bytes.fromhex(agent['key']), 'request', secrets.token_hex(16), payload)
            check('unavailable nonce store fails closed', direct.post(agent['endpoint'], json=unavailable, verify=agent['ca_bundle'], timeout=5).status_code == 503)
            dbpath.with_name('nonce.hidden').rename(dbpath)
            with sqlite3.connect(dbpath) as db:
                db.execute("CREATE TRIGGER synthetic_fail BEFORE INSERT ON consumed_nonces BEGIN SELECT RAISE(ABORT, 'synthetic failure'); END")
            failure = sign_message(bytes.fromhex(agent['key']), 'request', secrets.token_hex(16), payload)
            check('nonce write failure fails closed', direct.post(agent['endpoint'], json=failure, verify=agent['ca_bundle'], timeout=5).status_code == 503)
            with sqlite3.connect(dbpath) as db: db.execute('DROP TRIGGER synthetic_fail')
            check('agent recovers after write failure', request_agent(one, 'hello.txt')['ok'] is True)
            proc.terminate(); proc.wait(timeout=5)
            for suffix in ('-wal', '-shm'):
                sidecar = Path(str(dbpath) + suffix)
                if sidecar.exists(): sidecar.unlink()
            dbpath.write_bytes(b'synthetic corrupt sqlite state')
            corrupt = subprocess.Popen([sys.executable, str(HERE / 'agent_server.py')], env=agent_envs[0], user=identities[0].pw_uid, group=identities[0].pw_gid, extra_groups=[], close_fds=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            processes.append(corrupt)
            check('corrupt nonce store prevents agent startup', corrupt.wait(timeout=5) != 0)
            print('All selected concurrency and communication scenarios completed', flush=True)
            return 0
        finally:
            for p in reversed(processes):
                if p.poll() is None: p.terminate()
            for p in reversed(processes):
                try: p.wait(timeout=5)
                except subprocess.TimeoutExpired: p.kill(); p.wait()

if __name__ == '__main__':
    sys.exit(main())

