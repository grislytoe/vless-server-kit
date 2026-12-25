#!/usr/bin/env python3
"""Root-only state manager. RPC is local, peer-UID checked and has a fixed vocabulary."""
import argparse
import base64
import copy
import json
import os
import secrets
from pathlib import Path
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time
import uuid
from datetime import datetime, timezone

if os.name == 'posix':
    import fcntl
    import grp
    import pwd

from config import client_config, client_url, server_config, speed_limit, validate, validate_credentials, write
from panel_setup import password_hash, verify_password, write_auth
from traffic_stats import TrafficStore, query_snapshot
from torrent_events import BlockEvents, listen
from network_transaction import remove_journal

DEFAULT_LIMIT_MBPS = 100
STATE = Path('/var/lib/vless-optimized')
CONFIG = Path('/usr/local/etc/xray/config.json')
SOCKET = '/run/vless-admin/control.sock'
COVER = Path('/var/www/vless-cover/index.html')


def load(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))


def validate_clients(clients):
    if not isinstance(clients, list) or len(clients) > 500:
        raise ValueError('Maximum 500 keys, including inactive keys.')
    seen = set()
    for c in clients:
        value = str(uuid.UUID(c['id']))
        if value != c['id'] or value in seen or type(c['active']) is not bool:
            raise ValueError('Invalid or duplicate client.')
        speed_limit(c)
        if type(c.get('allow_torrents', False)) is not bool:
            raise ValueError('Invalid torrent exception.')
        seen.add(value)
        if not isinstance(c['name'], str) or not 1 <= len(c['name']) <= 80 or any(ord(v) < 32 for v in c['name']):
            raise ValueError('Name must contain 1–80 printable characters.')
    return clients


def with_default_limits(clients):
    # Pre-1.7 installations omitted the field on unlimited keys. Since 1.7
    # zero is an explicit opt-out and must survive subsequent updates.
    return [{'limit_mbps': DEFAULT_LIMIT_MBPS} | client for client in clients]


class Manager:
    def __init__(self, state=STATE, config=CONFIG, runner=subprocess.run, auth_path='/etc/vless-panel/admin.json', cover=COVER):
        self.state, self.config, self.runner = Path(state), Path(config), runner
        self.auth_path = Path(auth_path)
        self.cover = Path(cover)
        self.thread_lock = threading.RLock()
        self.events = BlockEvents()

    def collect_stats(self, strict=False):
        store = TrafficStore(self.state / 'traffic.sqlite3')
        identities = [c['id'] for c in self.initialize()]
        self.events.flush(store, identities)
        try:
            epoch, values = query_snapshot()
            store.collect(identities, epoch, values)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
            store.failed()
            if strict:
                raise

    def initialize(self):
        target = self.state / 'clients.json'
        if not target.exists():
            c = validate_credentials(load(self.state / 'credentials.json'))
            write(target, [dict(id=c['uuid'], name='Initial key', active=True, limit_mbps=DEFAULT_LIMIT_MBPS,
                                created=datetime.now(timezone.utc).isoformat())])
        return validate_clients(load(target))

    def initialize_for_install(self):
        # Only the installer runs migration, under its lock after the backup.
        clients = self.initialize()
        updated = with_default_limits(clients)
        if updated != clients:
            write(self.state / 'clients.json', updated)
            print(f'Applied {DEFAULT_LIMIT_MBPS} Mbps to {sum("limit_mbps" not in c for c in clients)} legacy keys.')

    def _install_config(self, data):
        write(self.config, data)
        if os.name == 'posix' and os.geteuid() == 0:
            os.chown(self.config, 0, grp.getgrnam('xray').gr_gid)
            os.chmod(self.config, 0o640)

    def restart_xray(self):
        # Validated admin changes/rollback are intentional starts, not crashes.
        # Clear their accumulated limit; systemd's automatic crash loop remains
        # bounded by the unit's unchanged StartLimit/Restart settings.
        self.runner(['systemctl', 'reset-failed', 'xray'], check=True, capture_output=True, timeout=10)
        self.runner(['systemctl', 'restart', 'xray'], check=True, capture_output=True, timeout=30)
        self.runner(['systemctl', 'is-active', '--quiet', 'xray'], check=True, timeout=10)

    @staticmethod
    def verify_ports(settings):
        # Check both actual REALITY fallbacks, including SNI and the certificate.
        context = ssl.create_default_context()
        context.load_verify_locations(cafile=f"/etc/letsencrypt/live/{settings['domain']}/fullchain.pem")
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.set_alpn_protocols(['h2'])
        for port in dict.fromkeys((443, settings['port'], settings.get('backup_port'))):
            if port:
                with socket.create_connection((settings['inbound_ip'], port), timeout=4) as raw:
                    with context.wrap_socket(raw, server_hostname=settings['domain']) as tls:
                        if tls.selected_alpn_protocol() != 'h2':
                            raise RuntimeError('HTTPS fallback failed.')

    def apply(self, clients, *, block_torrents=None, ports=None):
        """A durable journal recovers crashes between config and state replacement."""
        validate_clients(clients)
        previous = validate(load(self.state / 'settings.json'))
        settings = previous if block_torrents is None else validate(dict(previous, block_torrents=block_torrents))
        if ports is not None:
            settings = validate(dict(settings, port=ports[0], backup_port=ports[1]))
        credentials = validate_credentials(load(self.state / 'credentials.json'))
        new_config = server_config(settings, credentials, clients)
        with tempfile.TemporaryDirectory(prefix='apply-', dir=self.state) as tmp:
            staged = Path(tmp) / 'config.json'
            write(staged, new_config)
            self.runner(['/usr/local/bin/xray', 'run', '-test', '-config', str(staged)],
                        check=True, capture_output=True, timeout=20)
        transaction = self.state / 'pending.json'
        journal = dict(config=load(self.config), clients=self.initialize())
        if settings != previous:
            journal['settings'] = previous
        exports = {}
        if settings['port'] != previous['port'] and any(
                v['id'] == credentials['uuid'] and v['active'] for v in clients):
            link = client_url(settings, credentials) + '\n'
            for name in ('client.txt', 'client.json', 'client-qr.png'):
                target = self.state / name
                if not target.is_file():
                    continue
                journal.setdefault('exports', {})[name] = base64.b64encode(target.read_bytes()).decode()
                if name == 'client-qr.png':
                    exports[name] = self.runner(['/usr/bin/qrencode', '-o', '-', '-s', '8'],
                        input=link.encode(), capture_output=True, check=True, timeout=10).stdout
                else:
                    exports[name] = link if name == 'client.txt' else client_config(settings, credentials)
        write(transaction, journal)
        try:
            self.collect_stats()
            self._install_config(new_config)
            # Restart deliberately closes existing streams, so revocation is immediate.
            self.restart_xray()
            if ports is not None:
                self.verify_ports(settings)
            for name, value in exports.items():
                write(self.state / name, value)
            if settings != previous:
                write(self.state / 'settings.json', settings)
            else:
                write(self.state / 'clients.json', clients)
            remove_journal(transaction)
        except Exception:
            self.recover()
            raise

    def recover(self):
        from network_transaction import OutboundTransaction
        OutboundTransaction(self).recover()
        self.recover_clients()

    def recover_clients(self, restart=True):
        transaction = self.state / 'pending.json'
        if transaction.exists():
            old = load(transaction)
            self._install_config(old['config'])
            write(self.state / 'clients.json', validate_clients(old['clients']))
            if 'settings' in old:
                write(self.state / 'settings.json', validate(old['settings']))
            for name in ('client.txt', 'client.json', 'client-qr.png'):
                if name in old.get('exports', {}):
                    write(self.state / name, base64.b64decode(old['exports'][name], validate=True))
            if restart:
                self.restart_xray()
            remove_journal(transaction)

    def dispatch(self, request):
        with self.thread_lock:
            if request.get('action') == 'outbound_info':
                settings = validate(load(self.state / 'settings.json'))
                result = {k: settings[k] for k in ('inbound_ip', 'outbound_ip')}
                result['port'] = settings['port']
                result['backup_port'] = settings.get('backup_port', 0)
                result['block_torrents'] = settings.get('block_torrents', False)
                job = self.state / 'outbound-job.json'
                result['job'] = load(job) if job.exists() else None
                return result
            if request.get('action') == 'outbound_status':
                # Atomic root-owned job status is readable while the worker holds
                # the global lock; it contains no credentials or arbitrary paths.
                from change_outbound import job_status
                return job_status(self, request['id'])
            return self._locked_dispatch(request)

    def _locked_dispatch(self, request):
        fd = os.open('/run/vless-optimized-lock/install.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'a') as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise ValueError('An installation or another operation is running.')
            return self._dispatch(request)

    def _dispatch(self, request):
        self.recover()
        if request.get('action') == 'outbound_start':
            from change_outbound import queue_change
            return queue_change(self, request['outbound'], request['id'])
        if request.get('action') == 'cover_get':
            return dict(html=self.cover.read_text(encoding='utf-8'))
        if request.get('action') == 'cover_save':
            value = request.get('html')
            if (not isinstance(value, str) or not value.strip() or len(value.encode('utf-8')) > 262144 or
                    any(ord(c) < 32 and c not in '\r\n\t' for c in value)):
                raise ValueError('HTML must contain 1–262144 UTF-8 bytes without control characters.')
            backups = self.state / 'backups'
            backups.mkdir(mode=0o700, exist_ok=True)
            fd, backup = tempfile.mkstemp(prefix='cover-', suffix='.html', dir=backups)
            with os.fdopen(fd, 'wb') as file:
                file.write(self.cover.read_bytes())
                file.flush()
                os.fsync(file.fileno())
            write(self.cover, value, private=False)
            return dict(ok=True)
        if request.get('action') in ('appearance_get', 'appearance_save'):
            settings = validate(load(self.state / 'settings.json'))
            if request['action'] == 'appearance_save':
                if type(request.get('newyear')) is not bool:
                    raise ValueError('Invalid theme.')
                settings['panel_newyear'] = request['newyear']
                write(self.state / 'settings.json', settings)
            return dict(newyear=settings.get('panel_newyear', False))
        if request.get('action') == 'collect_stats':
            self.collect_stats()
            return dict(ok=True)
        if request.get('action') == 'statistics':
            clients = self.initialize()
            store = TrafficStore(self.state / 'traffic.sqlite3')
            self.events.flush(store, [c['id'] for c in clients])
            traffic, blocks = store.read(), store.blocks()
            return {c['id']: dict(traffic.get(c['id'], {}), name=c['name'], active=c['active'],
                                  torrent=blocks.get(c['id'], dict(total=0, day=0, last=None)))
                    for c in clients}
        if request.get('action') == 'change_password':
            current, password = request.get('current_password'), request.get('new_password')
            if not isinstance(current, str) or not isinstance(password, str) or not 16 <= len(password) <= 256 or len(current) > 256:
                return dict(ok=False, error='invalid_password')
            auth = load(self.auth_path)
            if not verify_password(current, auth):
                return dict(ok=False, error='wrong_password')
            salt = secrets.token_hex(16)
            auth.update(salt=salt, password_hash=password_hash(password, salt, 32768, 3),
                        scrypt_n=32768, scrypt_p=3, version=secrets.token_hex(32))
            write_auth(self.auth_path, auth)
            return dict(ok=True)
        self.recover()
        clients = self.initialize()
        action = request.get('action')
        if action == 'list':
            s, c = load(self.state / 'settings.json'), load(self.state / 'credentials.json')
            rows = []
            for v in clients:
                identity = dict(c, uuid=v['id'])
                row = dict(v, port=s['port'], block_torrents=s.get('block_torrents', False),
                           link=client_url(s, identity, v['name']) if v['active'] else '')
                if v['active'] and s.get('backup_port'):
                    row.update(backup_port=s['backup_port'],
                               backup_link=client_url(s, identity, v['name'], backup=True))
                rows.append(row)
            return rows
        if action == 'vpn_ports':
            primary, backup = request['port'], request['backup_port']
            current = validate(load(self.state / 'settings.json'))
            validate(dict(current, port=primary, backup_port=backup))
            previous = (current['port'], current.get('backup_port', 0))
            if (primary, backup) == previous:
                self.verify_ports(current)
                return dict(ok=True)
            for port in {primary, backup} - {0, 443, *previous}:
                # The manager intentionally has no capability to bind privileged ports.
                try:
                    if port < 1024:
                        result = self.runner(['/usr/bin/ss', '-H', '-ltn', f'sport = :{port}'],
                                             capture_output=True, check=True, timeout=4)
                        if result.stdout:
                            return dict(ok=False, error='port_unavailable', port=port)
                    else:
                        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as check:
                            if os.name == 'posix':
                                check.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                            check.bind((current['inbound_ip'], port))
                            check.listen(1)
                except OSError:
                    return dict(ok=False, error='port_unavailable', port=port)
            self.apply(clients, ports=(primary, backup))
            return dict(ok=True)
        if action in ('torrent_policy', 'torrent_exception'):
            enabled = request.get('enabled')
            if type(enabled) is not bool:
                raise ValueError('Expected explicit torrent policy.')
            blocking = validate(load(self.state / 'settings.json')).get('block_torrents', False)
            if action == 'torrent_policy':
                if enabled != blocking:
                    self.apply(clients, block_torrents=enabled)
                return {'ok': True}
        updated = copy.deepcopy(clients)
        if action == 'add':
            updated.append(dict(id=str(uuid.uuid4()), name=request.get('name', '').strip(), active=True,
                                limit_mbps=DEFAULT_LIMIT_MBPS,
                                created=datetime.now(timezone.utc).isoformat()))
        elif action in ('deactivate', 'delete', 'limit', 'torrent_exception'):
            value = str(uuid.UUID(request['id']))
            target = next((v for v in updated if v['id'] == value), None)
            if target is None:
                raise ValueError('Key not found.')
            if action == 'torrent_exception':
                if not target['active']:
                    raise ValueError('Active key required.')
                if enabled == target.get('allow_torrents', False):
                    return {'ok': True}
                if enabled:
                    target['allow_torrents'] = True
                else:
                    target.pop('allow_torrents')
                if not blocking:
                    write(self.state / 'clients.json', validate_clients(updated))
                    return {'ok': True}
            elif action == 'limit':
                if not target['active'] or 'limit_mbps' not in request:
                    raise ValueError('Active key and explicit rate required.')
                rate = speed_limit(request)
                if rate == speed_limit(target):
                    return {'ok': True}
                target['limit_mbps'] = rate
            elif action == 'delete':
                updated.remove(target)
            else:
                target['active'] = False
        else:
            raise ValueError('Unknown action.')
        self.apply(updated)
        # Never leave an exported initial key appearing usable after revocation.
        initial = load(self.state / 'credentials.json')['uuid']
        if not any(v['id'] == initial and v['active'] for v in updated):
            for name in ('client.txt', 'client.json', 'client-qr.png'):
                (self.state / name).unlink(missing_ok=True)
        return {'ok': True}


def serve():
    expected_uid = pwd.getpwnam('vless-panel').pw_uid
    manager = Manager()
    listen(manager.events)
    # The installer starts this service while it still owns the global lock.
    # Bind the RPC listener now; defer recovery/initialization to locked dispatch
    # and retrying samples so startup never fails or mutates locked state.
    def collect_loop():
        while True:
            try:
                manager.dispatch(dict(action='collect_stats'))
            except Exception:
                print('Statistics sample unavailable.', flush=True)
            time.sleep(5)
    threading.Thread(target=collect_loop, daemon=True).start()
    Path(SOCKET).unlink(missing_ok=True)
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(SOCKET)
        os.chmod(SOCKET, 0o660)
        listener.listen(16)
        while True:
            conn, _ = listener.accept()
            with conn:
                conn.settimeout(5)
                _, uid, _ = struct.unpack('3i', conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                if uid not in (0, expected_uid):
                    continue
                try:
                    raw = conn.makefile('rb').readline(1_600_001)
                    if len(raw) > 1_600_000 or not raw.endswith(b'\n'):
                        raise ValueError('Request too large.')
                    request = json.loads(raw)
                    if len(raw) > 8192 and request.get('action') != 'cover_save':
                        raise ValueError('Request too large.')
                    response = dict(result=manager.dispatch(request))
                except (ValueError, KeyError, TypeError):
                    response = dict(error='Invalid request or key.')
                except Exception:
                    # Details belong in root's journal, never in public HTTP responses.
                    # Do not include request data / credentials in exception logs.
                    print('Local manager operation failed.', flush=True)
                    response = dict(error='Apply failed; inspect journalctl -u vless-admin.')
                try:
                    conn.sendall(json.dumps(response).encode() + b'\n')
                except OSError:
                    pass


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('command', choices=['init', 'serve', 'recover', 'collect'])
    command = parser.parse_args().command
    if command == 'serve':
        serve()
    elif command == 'recover':
        Manager().recover()
    elif command == 'collect':
        Manager().collect_stats()
    else:
        Manager().initialize_for_install()
