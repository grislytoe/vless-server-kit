"""Disposable GitHub runner ONLY: real services, Unix permissions, HTTPS and CRUD.

This intentionally writes fixed system paths. Never run on a user's VPS.
"""
import grp
import fcntl
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import uuid
from urllib.parse import urlencode

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from config import DEFAULTS, new_credentials, server_config, write
from panel_setup import password_hash
from panel import rpc
from probe import available_port
from traffic_stats import TrafficStore


def run(*command):
    return subprocess.run(command, check=True, capture_output=True, text=True)


def main():
    if os.environ.get('GITHUB_ACTIONS') != 'true' or os.environ.get('VLESS_SYSTEMD_SMOKE') != '1' or os.geteuid() != 0:
        raise SystemExit('Only allowed as root on an explicitly enabled disposable GitHub runner.')
    state = Path('/var/lib/vless-optimized')
    target = Path('/opt/vless-optimized')
    if state.exists() or target.exists():
        raise SystemExit('Refusing to touch an existing managed server.')
    base = Path(__file__).resolve().parents[1]
    state.mkdir(mode=0o700)
    (state / 'ci-fixture').write_text('Disposable GitHub runner only\n')
    run('groupadd', '--system', 'vless-admin')
    run('useradd', '--system', '--user-group', '--no-create-home', '--shell', '/usr/sbin/nologin', 'vless-panel')
    run('useradd', '--system', '--user-group', '--no-create-home', '--shell', '/usr/sbin/nologin', 'xray')
    target.mkdir(mode=0o755)
    cover = Path('/var/www/vless-cover')
    cover.mkdir(parents=True, mode=0o755)
    (cover / 'index.html').write_text('<h1>Original cover</h1>')
    for name in ('limiter.py', 'config.py', 'admin.py', 'panel.py', 'panel_setup.py', 'security_state.py', 'traffic_stats.py', 'torrent_events.py', 'network_transaction.py', 'change_outbound.py', 'preflight.py', 'probe.py', 'update_guard.py'):
        shutil.copyfile(base / name, target / name)
    for name in ('templates', 'static'):
        shutil.copytree(base / name, target / name)
    shutil.copyfile(os.environ['XRAY_TEST_BIN'], '/usr/local/bin/xray')
    os.chmod('/usr/local/bin/xray', 0o755)
    s = dict(DEFAULTS, domain='vpn.example.test', inbound_ip='127.0.0.1', outbound_ip='127.0.0.2',
             port=available_port(), fallback_port=available_port(), fingerprint='chrome',
             panel_path='/manage-' + secrets.token_hex(16))
    c = new_credentials('/usr/local/bin/xray')
    write(state / 'settings.json', s)
    write(state / 'credentials.json', c)
    write(state / 'clients.json', [dict(id=c['uuid'], name='Existing key', active=True,
        created='2026-12-15T00:00:00+00:00')])
    TrafficStore(state / 'traffic.sqlite3').collect([c['uuid']], 'previous-core',
        {c['uuid']: dict(uplink=1234, downlink=5678)})
    directory = Path('/usr/local/etc/xray')
    directory.mkdir(parents=True, mode=0o750)
    os.chown(directory, 0, grp.getgrnam('xray').gr_gid)
    write(directory / 'config.json', server_config(s, c))
    os.chown(directory / 'config.json', 0, grp.getgrnam('xray').gr_gid)
    os.chmod(directory / 'config.json', 0o640)
    authdir = Path('/etc/vless-panel')
    authdir.mkdir(mode=0o750)
    os.chown(authdir, 0, grp.getgrnam('vless-admin').gr_gid)
    password, salt = secrets.token_urlsafe(32), secrets.token_hex(16)
    write(authdir / 'admin.json', dict(username='test-admin', salt=salt, secret=secrets.token_hex(32),
        password_hash=password_hash(password, salt), domain=s['domain'], panel_path=s['panel_path']))
    os.chown(authdir / 'admin.json', 0, grp.getgrnam('vless-admin').gr_gid)
    os.chmod(authdir / 'admin.json', 0o640)
    unit = (base / 'install.sh').read_text().split('cat > "$WORK/xray.service" <<\'UNIT\'\n')[1].split('\nUNIT\n')[0]
    Path('/etc/systemd/system/xray.service').write_text(unit + '\n')
    nginx_user = re.search(r'^\s*user\s+([^\s;]+)', Path('/etc/nginx/nginx.conf').read_text(), re.M)[1]
    nginx_group = run('id', '-gn', nginx_user).stdout.strip()
    for path in (base / 'services').glob('*.service'):
        text = path.read_text().replace('Group=www-data\n', 'Group=' + nginx_group + '\n')
        (Path('/etc/systemd/system') / path.name).write_text(text)
    run('systemctl', 'daemon-reload')
    try:
        # Reproduce install.sh --update: services start before the install lock
        # is released, with existing clients and counters. No state may be
        # initialized/recovered/collected until the installer has committed.
        lockdir = Path('/run/vless-optimized-lock')
        lockdir.mkdir(mode=0o700, exist_ok=True)
        protected = {name: (state / name).read_bytes() for name in
            ('settings.json', 'credentials.json', 'clients.json', 'traffic.sqlite3')}
        with (lockdir / 'install.lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            inode = os.fstat(lock.fileno()).st_ino
            run('systemctl', 'start', 'xray', 'vless-admin', 'vless-panel')
            for _ in range(30):
                if Path('/run/vless-panel/http.sock').exists() and Path('/run/vless-admin/control.sock').exists():
                    break
                time.sleep(0.2)
            time.sleep(2.5)  # Exceed the installer's two-second health check.
            run('systemctl', 'is-active', '--quiet', 'xray', 'vless-admin', 'vless-panel')
            pid = run('systemctl', 'show', '-p', 'MainPID', '--value', 'vless-admin').stdout.strip()
            assert (lockdir / 'install.lock').stat().st_ino == inode
            try:
                rpc(dict(action='list'))
            except RuntimeError:
                pass  # Expected busy response while this process holds the lock.
            else:
                raise AssertionError('Broker read/mutated managed state under the install lock')
            for name, value in protected.items():
                assert (state / name).read_bytes() == value, name
        assert rpc(dict(action='list'))[0]['id'] == c['uuid']
        assert run('systemctl', 'show', '-p', 'MainPID', '--value', 'vless-admin').stdout.strip() == pid
        assert TrafficStore(state / 'traffic.sqlite3').read()[c['uuid']]['download'] >= 5678
        print('PASS: manager stays alive under installer lock; keys/counters unchanged and RPC resumes after unlock.')
        # SIGKILL is handled by the same ExecStopPost used for IP changes.
        # Stop the broker so this test specifically exercises service recovery.
        run('systemctl', 'stop', 'vless-admin')
        previous_settings = json.loads((state / 'settings.json').read_text())
        previous_config = json.loads((directory / 'config.json').read_text())
        write(state / 'pending-outbound.json', dict(version=1, settings=previous_settings, config=previous_config))
        write(state / 'settings.json', dict(previous_settings, outbound_ip='127.0.0.3'))
        changed = json.loads(json.dumps(previous_config))
        changed['outbounds'][0]['sendThrough'] = '127.0.0.3'
        write(directory / 'config.json', changed)
        killed = subprocess.run(['systemd-run', '--unit=vless-outbound-crash-test', '--wait', '--collect',
            '--property=Type=oneshot',
            '--property=ExecStopPost=/usr/bin/python3 /opt/vless-optimized/change_outbound.py --recover',
            '/usr/bin/python3', '-c', 'import os, signal; os.kill(os.getpid(), signal.SIGKILL)'],
            capture_output=True, text=True)
        assert killed.returncode != 0, 'Crash test did not fail as intended'
        assert not (state / 'pending-outbound.json').exists(), killed.stdout + killed.stderr
        assert json.loads((state / 'settings.json').read_text()) == previous_settings
        assert json.loads((directory / 'config.json').read_text()) == previous_config
        run('systemctl', 'enable', 'vless-outbound-recover')
        # Exercise boot mode without starting Xray from an ordered Before= unit.
        run('systemctl', 'stop', 'xray')
        write(state / 'pending-outbound.json', dict(version=1, settings=previous_settings, config=previous_config))
        write(state / 'settings.json', dict(previous_settings, outbound_ip='127.0.0.3'))
        run('systemctl', 'start', 'vless-outbound-recover')
        assert not (state / 'pending-outbound.json').exists()
        assert subprocess.run(['systemctl', 'is-active', '--quiet', 'xray']).returncode != 0
        run('systemctl', 'start', 'xray', 'vless-admin')
        for _ in range(30):
            try:
                rpc(dict(action='appearance_get'))
                break
            except OSError:
                time.sleep(0.2)
        # Cover writes are performed through the hardened root unit's fixed path.
        rpc(dict(action='cover_save', html='<h1>Managed cover</h1>'))
        assert (cover / 'index.html').read_text() == '<h1>Managed cover</h1>'
        rpc(dict(action='appearance_save', newyear=True))
        assert rpc(dict(action='appearance_get'))['newyear'] is True
        # Launch through the actual restricted root broker, not the test process.
        # The public preflight must reject this loopback lab without changing it.
        identifier = str(uuid.uuid4())
        assert rpc(dict(action='outbound_start', outbound='8.8.4.4', id=identifier))['ok']
        for _ in range(100):
            job = rpc(dict(action='outbound_status', id=identifier))
            if job['status'] != 'pending':
                break
            time.sleep(0.1)
        assert job['status'] == 'error', job
        assert json.loads((state / 'settings.json').read_text())['outbound_ip'] == previous_settings['outbound_ip']
        assert not (state / 'pending-outbound.json').exists()
        print('PASS: real systemd SIGKILL/boot recovery, cover permissions and persisted theme.')
        with tempfile.TemporaryDirectory(prefix='vless-service-') as tmp:
            root = Path(tmp)
            key, cert = root / 'key.pem', root / 'cert.pem'
            run('openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', str(key),
                '-out', str(cert), '-days', '1', '-subj', '/CN=vpn.example.test')
            port = available_port()
            Path('/etc/nginx/conf.d/vless-smoke.conf').write_text(f'''
server {{
    listen 127.0.0.1:{port} ssl;
    server_name vpn.example.test;
    ssl_certificate {cert};
    ssl_certificate_key {key};
    location / {{
        proxy_pass http://unix:/run/vless-panel/http.sock;
        proxy_set_header Host vpn.example.test;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-Proto https;
    }}
}}
''')
            run('nginx', '-t')
            run('systemctl', 'restart', 'nginx')
            cookie = ''
            context = ssl._create_unverified_context()  # Local test-only certificate.
            def request(method, path, data=None):
                nonlocal cookie
                conn = http.client.HTTPSConnection('127.0.0.1', port, context=context, timeout=60)
                headers = {'Host': s['domain'], 'Cookie': cookie}
                body = None
                if data is not None:
                    body = urlencode(data)
                    headers['Content-Type'] = 'application/x-www-form-urlencoded'
                    headers['Origin'] = 'https://' + s['domain']
                conn.request(method, s['panel_path'] + path, body, headers)
                response = conn.getresponse()
                if response.getheader('Set-Cookie'):
                    cookie = response.getheader('Set-Cookie').split(';', 1)[0]
                payload = response.read()
                status = response.status
                if status in (302, 303):
                    location = response.getheader('Location')
                    assert location.startswith('/') or location.startswith('https://' + s['domain'] + '/'), 'Unsafe redirect scheme'
                conn.close()
                return status, payload
            status, html = request('GET', '/login')
            assert status == 200, status
            csrf = re.search(rb'name="csrf" value="([^"]+)"', html)[1].decode()
            assert request('POST', '/login', dict(csrf=csrf, username='test-admin', password=password))[0] == 303
            for _ in range(20):
                status, payload = request('GET', '/statistics')
                statistics = json.loads(payload)
                if status == 200 and c['uuid'] in statistics:
                    break
                time.sleep(0.5)
            assert statistics[c['uuid']]['online'] is False, statistics
            hook = Path('/run/vless-events/block.sock')
            assert hook.is_socket() and hook.stat().st_mode & 0o777 == 0o620
            run('runuser', '-u', 'xray', '--', '/usr/bin/test', '-w', str(hook))
            run('runuser', '-u', 'vless-panel', '--', '/usr/bin/test', '!', '-w', str(hook))
            assert statistics[c['uuid']]['torrent'] == dict(total=0, day=0, last=None)
            assert Path('/run/xray-stats').stat().st_mode & 0o777 == 0o750
            assert run('runuser', '-u', 'vless-panel', '--', '/usr/bin/test', '!', '-r',
                       '/run/xray-stats/api.sock').returncode == 0
            status, html = request('GET', '/')
            assert status == 200, status
            csrf = re.search(rb'name="csrf" value="([^"]+)"', html)[1].decode()
            # One permitted start in a minute: consecutive validated key changes
            # must not trip the crash-loop limiter and leave the VPN stopped.
            limit = Path('/etc/systemd/system/xray.service.d/ci-start-limit.conf')
            limit.parent.mkdir(parents=True, exist_ok=True)
            limit.write_text('[Unit]\nStartLimitIntervalSec=60\nStartLimitBurst=1\n')
            run('systemctl', 'daemon-reload')
            run('systemctl', 'reset-failed', 'xray')
            run('systemctl', 'restart', 'xray')
            assert request('POST', '/add', dict(csrf=csrf, name='Service test'))[0] == 303
            keys = rpc(dict(action='list'))
            assert len(keys) == 2 and keys[1]['limit_mbps'] == 100
            path = '/key/' + keys[1]['id'] + '/limit'
            assert request('POST', path, dict(csrf=csrf, enabled='on', limit_mbps='25'))[0] == 303
            assert Path('/run/xray-stats/limit.sock').is_socket()
            limited = rpc(dict(action='list'))
            assert limited[1]['limit_mbps'] == 25 and limited[1]['link'] == keys[1]['link']
            global_path = '/network/torrents'
            exception = '/key/' + keys[1]['id'] + '/torrents'
            assert request('POST', global_path, dict(csrf=csrf, enabled='on'))[0] == 303
            assert rpc(dict(action='outbound_info'))['block_torrents']
            assert request('POST', exception, dict(csrf=csrf, enabled='on'))[0] == 303
            rules = json.loads((directory / 'config.json').read_text())['routing']['rules']
            assert rules[0]['user'] == [keys[0]['id']] and rules[0]['protocol'] == ['bittorrent']
            assert rules[1]['user'] == [keys[1]['id']] and rules[1]['outboundTag'].startswith('limit-')
            assert request('POST', global_path, dict(csrf=csrf, enabled='off'))[0] == 303
            pid = run('systemctl', 'show', '-p', 'MainPID', '--value', 'xray').stdout
            assert request('POST', exception, dict(csrf=csrf, enabled='off'))[0] == 303
            assert run('systemctl', 'show', '-p', 'MainPID', '--value', 'xray').stdout == pid
            assert request('POST', path, dict(csrf=csrf))[0] == 303
            assert rpc(dict(action='list')) == [keys[0], dict(keys[1], limit_mbps=0)]
            assert not Path('/run/xray-stats/limit.sock').exists()
            status, png = request('GET', '/key/' + keys[1]['id'] + '/qr.png')
            assert status == 200 and png.startswith(b'\x89PNG')
            assert request('POST', '/key/' + keys[0]['id'] + '/deactivate', dict(csrf=csrf))[0] == 303
            assert not rpc(dict(action='list'))[0]['active']
            assert request('POST', '/key/' + keys[1]['id'] + '/delete', dict(csrf=csrf))[0] == 303
            assert json.loads((directory / 'config.json').read_text())['inbounds'][0]['settings']['clients'] == []
            run('systemctl', 'is-active', '--quiet', 'xray')
            limit.unlink()
            run('systemctl', 'daemon-reload')
            print('PASS: consecutive key changes survive StartLimitBurst=1; automatic crash policy unchanged.')
            new_password = secrets.token_urlsafe(32)
            assert request('POST', '/password', dict(csrf=csrf, current_password='wrong',
                           new_password=new_password, confirmation=new_password))[0] == 400
            assert request('POST', '/password', dict(csrf=csrf, current_password=password,
                           new_password=new_password, confirmation=new_password))[0] == 303
            status, html = request('GET', '/login')
            csrf = re.search(rb'name="csrf" value="([^"]+)"', html)[1].decode()
            assert request('POST', '/login', dict(csrf=csrf, username='test-admin', password=password))[0] == 200
            assert request('POST', '/login', dict(csrf=csrf, username='test-admin', password=new_password))[0] == 303
            saved_auth = json.loads((authdir / 'admin.json').read_text())
            assert saved_auth['password_hash'] == password_hash(new_password, saved_auth['salt'], 32768, 3)
            assert (state / 'traffic.sqlite3').stat().st_mode & 0o777 == 0o600
            assert (authdir / 'admin.json').stat().st_mode & 0o777 == 0o640
            run('systemctl', 'is-active', '--quiet', 'xray', 'vless-admin', 'vless-panel', 'nginx')
            print('PASS: real systemd units, nonroot panel, Unix socket permissions, Nginx HTTPS, login, add, QR, deactivate, delete.')
    except Exception:
        result = subprocess.run(['journalctl', '-u', 'xray', '-u', 'vless-admin', '-u', 'vless-panel', '-n', '100', '--no-pager'], capture_output=True, text=True)
        print(result.stdout, file=sys.stderr)
        raise
    finally:
        subprocess.run(['systemctl', 'stop', 'vless-panel', 'vless-admin', 'xray'], check=False)
        Path('/etc/systemd/system/xray.service.d/ci-start-limit.conf').unlink(missing_ok=True)
        subprocess.run(['systemctl', 'daemon-reload'], check=False)


if __name__ == '__main__':
    main()
