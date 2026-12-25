"""Disposable CI only: execute the full installer --update twice and roll back.

Real installer, services, TLS, Xray, stats, files and key identity. Provider DNS/IP,
APT inventory refresh and ACME are substituted with a loopback fixture; this is
not a test of public DNS/certificate issuance or a deployment on a user's VPS.
"""
from contextlib import ExitStack, closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import ssl
import hashlib
import os
from pathlib import Path
import re
import secrets
import socket
import socketserver
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from urllib.parse import urlencode

BASE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BASE))
from config import client_config, client_url, nginx_config, server_config, validate, write
from panel import rpc
from panel_setup import password_hash, write_auth
import probe
from probe import available_port, udp_probe, wait_port
from traffic_stats import TrafficStore
from update_guard import capture, verify


STATE = Path('/var/lib/vless-optimized')
CERT = Path('/etc/letsencrypt/live/vpn.example.test')
PAYLOAD = b'installer-loopback-test\n' * 32768


def run(*command, **kwargs):
    return subprocess.run(command, check=True, capture_output=True, text=True, **kwargs)


def guarded():
    if (os.environ.get('GITHUB_ACTIONS') != 'true' or os.environ.get('VLESS_INSTALL_SMOKE') != '1'
            or os.geteuid() != 0):
        raise SystemExit('Only allowed on an explicitly enabled disposable GitHub runner.')
    settings = json.loads((STATE / 'settings.json').read_text())
    if (settings['domain'], settings['inbound_ip'], settings['outbound_ip']) != (
            'vpn.example.test', '127.0.0.1', '127.0.0.2') or not (STATE / 'ci-fixture').exists():
        raise SystemExit('Refusing to touch a non-test managed installation.')
    return settings


class HTTPHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        value = self.client_address[0].encode() if self.path == '/ip' else PAYLOAD
        if self.path in ('/large', '/cut'):
            value = PAYLOAD * 12
        self.send_response(200)
        self.send_header('Content-Length', str(len(value)))
        self.end_headers()
        self.wfile.write(value[:16384] if self.path == '/cut' else value)

    def log_message(self, *args):
        pass


class DNSHandler(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        response = data[:2] + b'\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00' + data[12:]
        response += b'\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xc0\x00\x02\x01'
        sock.sendto(response, self.client_address)


def fixture_probe(check_blocks=False, backup=False):
    settings = guarded()
    credentials = json.loads((STATE / 'credentials.json').read_text())
    clients = json.loads((STATE / 'clients.json').read_text())
    credentials['uuid'] = next(c['id'] for c in clients if c['active'])
    port = available_port()
    with tempfile.TemporaryDirectory(prefix='installer-probe-') as tmp:
        config = Path(tmp) / 'client.json'
        write(config, client_config(settings, credentials, socks_port=port, address=settings['inbound_ip'], backup=backup))
        with (Path(tmp) / 'log').open('w+') as log:
            process = subprocess.Popen(['/usr/local/bin/xray', 'run', '-config', str(config)], stdout=log, stderr=log)
            try:
                wait_port(port, process)
                command = ['curl', '--noproxy', '', '--proxy', f'socks5h://127.0.0.1:{port}',
                    '-fsS', '--max-time', '20']
                url = 'http://127.0.0.1:' + os.environ['CI_HTTP_PORT']
                # Restart/rollback deliberately closes streams. Wait for the
                # first read-only request to reconnect; never replay a mutation.
                for attempt in range(5):
                    try:
                        actual = run(*command, url + '/ip').stdout
                        break
                    except subprocess.CalledProcessError as error:
                        if attempt == 4 or error.returncode not in (7, 56, 97):
                            log.flush()
                            print((Path(tmp) / 'log').read_text(errors='replace')[-6000:], file=sys.stderr)
                            print(error.stderr[-1000:], file=sys.stderr)
                            print(run('journalctl', '-u', 'xray', '-u', 'nginx', '-n', '30', '--no-pager').stdout,
                                  file=sys.stderr)
                            raise
                        time.sleep(0.25)
                assert actual == settings['outbound_ip'], actual
                if check_blocks:
                    from integration import peer_test, PeerTCP, PeerUDP
                    for server, handler in ((socketserver.TCPServer, PeerTCP), (socketserver.UDPServer, PeerUDP)):
                        with server(('127.0.0.1', 0), handler) as sink:
                            sink.received = 0
                            threading.Thread(target=sink.serve_forever, daemon=True).start()
                            try:
                                peer_test(port, sink, handler is PeerUDP, False)
                            finally:
                                sink.shutdown()
                data = subprocess.run(command + [url + '/data'], check=True, capture_output=True).stdout
                assert data == PAYLOAD
                udp_probe(port, resolvers=('127.0.0.1',), dns_port=int(os.environ['CI_DNS_PORT']))
            finally:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
    print('PASS: installer probe used an existing key, real TLS tunnel, expected exit and UDP.')


def permit_lab(path):
    config = json.loads(path.read_text())
    config['outbounds'][0]['settings'] = dict(finalRules=[dict(action='allow', ip=['127.0.0.1'], port=int(p))
        for p in (os.environ['CI_HTTP_PORT'], os.environ['CI_DNS_PORT'], os.environ['CI_HTTPS_PORT'])])
    write(path, config)


def helper(mode, arguments):
    settings = guarded()
    if mode == 'network':
        validate(settings)
        print('CI: provider/public DNS preflight replaced by the guarded loopback fixture.')
    elif mode == 'rendered':
        permit_lab(Path(arguments[arguments.index('--output') + 1]) / 'config.json')
    elif mode == 'probe':
        assert '--large-download' in arguments
        # Keep the real probe, including curl, SHA256 and per-port Xray clients.
        # Only replace public destinations with the private test fixture.
        os.environ['CURL_CA_BUNDLE'] = str(CERT / 'fullchain.pem')
        origin = 'https://127.0.0.1:' + os.environ['CI_HTTPS_PORT']
        probe.EXIT_URLS = (origin + '/ip',)
        path = '/cut' if os.environ.get('CI_FAIL_DOWNLOAD') == '1' else '/large'
        probe.DOWNLOADS = ((origin + path, len(PAYLOAD) * 12, hashlib.sha256(PAYLOAD * 12).hexdigest()),)
        probe.udp_probe = lambda port: udp_probe(port, resolvers=('127.0.0.1',), dns_port=int(os.environ['CI_DNS_PORT']))
        sys.argv = arguments
        probe.main()


def totals():
    return {k: (v['upload'], v['download']) for k, v in TrafficStore(STATE / 'traffic.sqlite3').read().items()}


def ready():
    for _ in range(60):
        try:
            rpc(dict(action='list'))
            settings = guarded()
            for port in (settings['port'], settings['fallback_port']):
                with socket.create_connection(('127.0.0.1', port), timeout=0.2):
                    pass
            return
        except (OSError, RuntimeError):
            time.sleep(0.2)
    raise RuntimeError('Broker did not resume after installer exited.')


def panel_probe(settings, password):
    # Native HTTPS/cookies and the real unprivileged panel/broker after each
    # full update/rollback. The generated test password travels only on stdin.
    with tempfile.TemporaryDirectory(prefix='installer-login-') as tmp:
        jar = str(Path(tmp) / 'cookies')
        command = ['/usr/bin/curl', '--noproxy', '*', '--resolve', 'vpn.example.test:443:127.0.0.1',
            '--cacert', str(CERT / 'fullchain.pem'), '-fsS', '--max-time', '20', '-b', jar, '-c', jar]
        url = 'https://vpn.example.test' + settings['panel_path']
        form = run(*command, url + '/login').stdout
        csrf = re.search(r'name="csrf" value="([^"]+)"', form)[1]
        payload = urlencode(dict(csrf=csrf, username='test-admin', password=password))
        result = run(*command, '-D', '-', '-H', 'Content-Type: application/x-www-form-urlencoded',
            '-H', 'Origin: https://vpn.example.test', '--data-binary', '@-', url + '/login', input=payload)
        assert re.search(r'HTTP/[0-9.]+ 303', result.stdout), 'Panel rejected preserved credentials'
        html = run(*command, url + '/').stdout
        assert 'Existing updater client' in html and 'class="newyear"' in html
        assert 'Сайт-заглушка' in html
        assert '&lt;h1&gt;Managed cover&lt;/h1&gt;' in run(*command, url + '/cover').stdout
        network = run(*command, url + '/network').stdout
        assert '127.0.0.2' in network
        assert '<strong>Фильтр не гарантирует блокировку всего торрент-трафика.</strong>' in network
        print('PASS: preserved password logs in over HTTPS; keys, network, HTML and theme visible after update.')


def main():
    settings = guarded()
    run('systemctl', 'stop', 'vless-panel', 'vless-admin', 'xray')
    # This separate scenario performs three real logins. Do not inherit the
    # preceding smoke scenario's failed/valid attempts and hit its durable limit.
    # Production rate limiting stays enabled throughout the updater tests.
    with closing(sqlite3.connect('/var/lib/vless-panel/security.sqlite3')) as db, db:
        db.execute('DELETE FROM attempts')
    run('apt-get', 'install', '-y', 'certbot', 'qrencode')
    settings.update(port=443, fallback_port=26869, block_torrents=True)
    write(STATE / 'settings.json', settings)
    auth_path = Path('/etc/vless-panel/admin.json')
    auth = json.loads(auth_path.read_text())
    password = secrets.token_urlsafe(32)
    auth['password_hash'] = password_hash(password, auth['salt'], auth.get('scrypt_n', 16384), auth.get('scrypt_p', 1))
    write_auth(auth_path, auth)
    credentials = json.loads((STATE / 'credentials.json').read_text())
    clients = json.loads((STATE / 'clients.json').read_text())
    active = dict(id=str(uuid.uuid4()), name='Existing updater client', active=True, limit_mbps=20, created='2026-12-15T00:00:00Z')
    clients.append(active)
    clients.append(dict(id=str(uuid.uuid4()), name='Exception', active=True,
                        allow_torrents=True, created='2026-12-15T00:00:00Z'))
    write(STATE / 'clients.json', clients)
    link = client_url(settings, dict(credentials, uuid=active['id']), active['name'])
    # The previously revoked initial export must not be recreated by --update.
    assert not any(c['id'] == credentials['uuid'] and c['active'] for c in clients)
    CERT.mkdir(parents=True, mode=0o755, exist_ok=True)
    run('openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
        '-keyout', str(CERT / 'privkey.pem'), '-out', str(CERT / 'fullchain.pem'),
        '-subj', '/CN=vpn.example.test', '-addext', 'subjectAltName=DNS:vpn.example.test,IP:127.0.0.1')
    os.chmod(CERT / 'privkey.pem', 0o600)
    Path('/etc/nginx/conf.d/vless-smoke.conf').unlink(missing_ok=True)
    Path('/etc/nginx/sites-enabled/default').unlink(missing_ok=True)
    Path('/etc/nginx/conf.d/default.conf').unlink(missing_ok=True)
    with ExitStack() as stack:
        http = ThreadingHTTPServer(('127.0.0.1', 0), HTTPHandler)
        dns = socketserver.ThreadingUDPServer(('127.0.0.1', 0), DNSHandler)
        https = ThreadingHTTPServer(('127.0.0.1', 0), HTTPHandler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(CERT / 'fullchain.pem', CERT / 'privkey.pem')
        https.socket = ctx.wrap_socket(https.socket, server_side=True)
        os.environ['CI_HTTPS_PORT'] = str(https.server_address[1])
        for server in (http, dns, https):
            stack.callback(server.server_close)
            stack.callback(server.shutdown)
            threading.Thread(target=server.serve_forever, daemon=True).start()
        os.environ.update(CI_HTTP_PORT=str(http.server_address[1]), CI_DNS_PORT=str(dns.server_address[1]))
        config = Path('/usr/local/etc/xray/config.json')
        write(config, server_config(settings, credentials, clients))
        permit_lab(config)
        import grp
        os.chown(config, 0, grp.getgrnam('xray').gr_gid)
        os.chmod(config, 0o640)
        write('/etc/nginx/conf.d/vless-optimized.conf', nginx_config(settings, tls=True), private=False)
        run('nginx', '-t')
        run('systemctl', 'restart', 'nginx', 'xray', 'vless-admin', 'vless-panel')
        ready()
        # Real port switch including the TLS health check and fixed panel origin.
        primary, backup = available_port(), available_port()
        assert rpc(dict(action='vpn_ports', port=443, backup_port=backup))['ok']
        assert rpc(dict(action='vpn_ports', port=primary, backup_port=backup))['ok']
        settings = guarded()
        assert settings['port'] == primary and settings['backup_port'] == backup
        link = client_url(settings, dict(credentials, uuid=active['id']), active['name'])
        assert rpc(dict(action='list'))[-2]['link'] == link
        assert rpc(dict(action='list'))[-2]['backup_link'] == client_url(
            settings, dict(credentials, uuid=active['id']), active['name'], backup=True)
        for port in (primary, backup):
            status = run('curl', '--noproxy', '*', '--resolve', f'vpn.example.test:{port}:127.0.0.1',
                '--cacert', str(CERT / 'fullchain.pem'), '-sS', '--max-time', '8', '-o', '/dev/null', '-w', '%{http_code}',
                f"https://vpn.example.test:{port}" + settings['panel_path'] + '/login').stdout
            assert status == '404', status
        assert json.loads(config.read_text())['inbounds'][-1]['settings']['clients'] == []
        # The manager correctly discarded the test-only loopback allowances.
        permit_lab(config)
        os.chown(config, 0, grp.getgrnam('xray').gr_gid)
        os.chmod(config, 0o640)
        run('systemctl', 'restart', 'xray')
        fixture_probe()
        fixture_probe(check_blocks=True, backup=True)
        print('PASS: changed primary, added backup, panel restricted to 443, both tunnels and UDP.')
        counters = rpc(dict(action='statistics'))[active['id']]['torrent']
        assert counters['total'] == counters['day'] == 2 and counters['last']
        print('PASS: real Xray block notifications received over restricted Unix socket.')
        before = capture()
        assert 'limit_mbps' not in before['clients'][-1]
        script = r'''
set -Eeuo pipefail
apt-get() { printf 'CI: package inventory already provisioned\n'; }
certbot() { printf 'CI: public ACME replaced by trusted local fixture certificate\n'; }
python3() {
    case "${1##*/}" in
        preflight.py) /usr/bin/python3 "$CI_HELPER" --helper network "$@" ;;
        probe.py) /usr/bin/python3 "$CI_HELPER" --helper probe "$@" ;;
        config.py)
            /usr/bin/python3 "$@"
            if [[ "${2:-}" == render ]]; then /usr/bin/python3 "$CI_HELPER" --helper rendered "$@"; fi ;;
        *) /usr/bin/python3 "$@" ;;
    esac
}
curl() {
    if [[ "$*" == *https://vpn.example.test* ]]; then
        if [[ "$CI_FAIL_PANEL" == 1 ]]; then return 22; fi
        command curl --cacert /etc/letsencrypt/live/vpn.example.test/fullchain.pem "$@"
    else
        command curl --cacert /etc/ssl/certs/ca-certificates.crt "$@"
    fi
}
export -f apt-get certbot python3 curl
source "$CI_BUNDLE/install.sh" --update --archive=/tmp/xray-kit/core.zip
'''
        for attempt, failure in enumerate(('download', '', '', 'panel')):
            fail = bool(failure)
            ready()
            rpc(dict(action='collect_stats'))
            baseline = totals()
            config_before = config.read_bytes()
            env = dict(os.environ, CI_HELPER=str(Path(__file__).resolve()), CI_BUNDLE=str(BASE),
                CI_FAIL_DOWNLOAD='1' if failure == 'download' else '0',
                CI_FAIL_PANEL='1' if failure == 'panel' else '0', SSL_CERT_FILE=str(CERT / 'fullchain.pem'),
                NO_PROXY='127.0.0.1,vpn.example.test', DEBIAN_FRONTEND='noninteractive')
            result = subprocess.run(['bash', '-c', script], env=env, capture_output=True, text=True, timeout=300)
            if bool(result.returncode) != fail:
                print((result.stdout + result.stderr)[-18000:], file=sys.stderr)
                raise RuntimeError('Unexpected installer exit: ' + str(result.returncode))
            if failure == 'download':
                if '16384/' not in result.stdout or 'large HTTPS download unverified' not in result.stderr:
                    print((result.stdout + result.stderr)[-10000:], file=sys.stderr)
                    raise AssertionError('Installer did not report the expected 16 KiB HTTPS cutoff')
            else:
                assert result.stdout.count('bytes, SHA256 verified') >= 2
                print('PASS: installer verified the complete HTTPS archive on both VPN ports.')
            if fail:
                assert 'restoring managed files' in result.stderr
                print('CI intentional rollback output:\n' + (result.stdout + result.stderr)[-10000:], flush=True)
                assert config.read_bytes() == config_before, 'Rollback changed the previous Xray config'
            try:
                ready()
            except Exception:
                print(run('journalctl', '-u', 'xray', '-u', 'nginx', '-u', 'vless-admin', '-u', 'vless-panel',
                          '-u', 'vless-outbound-recover', '-n', '100', '--no-pager').stdout, file=sys.stderr)
                subprocess.run(['systemctl', 'status', 'xray', 'nginx', 'vless-admin', 'vless-panel', '--no-pager', '-l'])
                raise
            run('systemctl', 'is-active', '--quiet', 'xray', 'nginx', 'vless-admin', 'vless-panel')
            if attempt == 1:
                for client in before['clients']:
                    client.setdefault('limit_mbps', 100)
            verify(before, capture())
            if attempt == 1:
                assert before['clients'][-2]['limit_mbps'] == 20 and before['clients'][-1]['limit_mbps'] == 100
                assert any(rule['outboundTag'].endswith('-100') and rule['user'] == [clients[-1]['id']]
                           for rule in json.loads(config.read_text())['routing']['rules'])
                print('PASS: existing unlimited key migrated to 100 Mbps, custom limit preserved.')
            policy = json.loads(config.read_text())['routing']['rules'][0]
            assert policy['protocol'] == ['bittorrent'] and policy['user'] == [active['id']]
            assert client_url(settings, dict(credentials, uuid=active['id']), active['name']) == link
            assert not (STATE / 'client.txt').exists()
            rpc(dict(action='collect_stats'))
            assert rpc(dict(action='statistics'))[active['id']]['torrent'] == counters
            print('PASS: torrent counters and last block timestamp preserved.')
            after = totals()
            assert all(k in after and all(b >= a for a, b in zip(v, after[k])) for k, v in baseline.items())
            fixture_probe()
            fixture_probe(backup=True)
            panel_probe(settings, password)
            if not fail:
                assert (STATE / 'kit-version').read_text().strip() == (BASE / 'VERSION').read_text().strip()
            print('PASS: full installer ' + (f'rollback after {failure} failure' if fail else '--update') +
                  '; services, old/revoked keys, password/path, theme, HTML, traffic and tunnel preserved.')


if __name__ == '__main__':
    if len(sys.argv) > 2 and sys.argv[1] == '--helper':
        helper(sys.argv[2], sys.argv[3:])
    else:
        main()
