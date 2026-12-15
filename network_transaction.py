"""Root-only outgoing-IP transaction. Callers must hold the shared install lock."""
import copy
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import tempfile

from config import validate, write


def load(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))


def remove_journal(path):
    path.unlink()
    if os.name == 'posix':
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


class OutboundTransaction:
    def __init__(self, manager):
        self.manager = manager
        self.state = manager.state
        self.journal = self.state / 'pending-outbound.json'

    def recover(self, restart=True):
        if not self.journal.exists():
            return False
        old = load(self.journal)
        if old.get('version') != 1:
            raise ValueError('Unknown outgoing-IP journal; manual recovery required.')
        settings = validate(old['settings'])
        # Never roll statistics back to an old database: retain all collected epochs.
        if restart:
            self.manager.collect_stats()
        write(self.state / 'settings.json', settings)
        self.manager._install_config(old['config'])
        if restart:
            self.restart()
        remove_journal(self.journal)
        return True

    def restart(self):
        self.manager.runner(['systemctl', 'restart', 'xray'], check=True, capture_output=True, timeout=30)
        self.manager.runner(['systemctl', 'is-active', '--quiet', 'xray'], check=True, timeout=10)

    def protected(self):
        paths = [self.state / name for name in ('credentials.json', 'clients.json',
            'client.txt', 'client.json', 'client-qr.png', 'kit-version')]
        paths.append(self.manager.auth_path)
        paths.append(self.manager.cover)
        return {str(p): hashlib.sha256(p.read_bytes()).hexdigest() if p.exists() else None for p in paths}

    def change(self, outbound, preflight, probe):
        self.manager.recover()
        from update_guard import capture
        capture(self.state, self.manager.auth_path)
        settings = validate(load(self.state / 'settings.json'))
        new_settings = validate(dict(settings, outbound_ip=outbound))
        if outbound == settings['outbound_ip']:
            raise ValueError('This outgoing IP is already configured; nothing changed.')
        # Deliberately validate the NEW source only; the old IP may already be removed.
        preflight(settings['domain'], settings['inbound_ip'], outbound)
        self.manager.runner(['systemctl', 'is-active', '--quiet', 'xray'], check=True, timeout=10)
        self.manager.runner(['systemctl', 'is-enabled', '--quiet', 'xray'], check=True, timeout=10)
        protected = self.protected()
        old_config = load(self.manager.config)
        candidate = copy.deepcopy(old_config)
        direct = [v for v in candidate.get('outbounds', []) if v.get('tag') == 'direct']
        if len(direct) != 1 or direct[0].get('protocol') != 'freedom' or direct[0].get('sendThrough') != settings['outbound_ip']:
            raise ValueError('Saved source and managed direct outbound differ; inspect config first.')
        direct[0]['sendThrough'] = outbound
        with tempfile.TemporaryDirectory(prefix='outbound-test-', dir=self.state) as tmp:
            staged = Path(tmp) / 'config.json'
            write(staged, candidate)
            self.manager.runner(['/usr/local/bin/xray', 'run', '-test', '-config', str(staged)],
                                check=True, capture_output=True, timeout=20)
        # A failed sample aborts before restart instead of silently losing unsaved counters.
        self.manager.collect_stats(strict=True)
        baseline = self.stats_totals()
        backups = self.state / 'backups'
        backups.mkdir(mode=0o700, exist_ok=True)
        backup = Path(tempfile.mkdtemp(prefix='outbound-', dir=backups))
        old = dict(version=1, settings=settings, config=old_config)
        write(backup / 'restore.json', old)
        write(backup / 'protected-sha256.json', protected)
        with closing(sqlite3.connect(self.state / 'traffic.sqlite3')) as src, closing(sqlite3.connect(backup / 'traffic.sqlite3')) as dst:
            src.backup(dst)
        if os.name == 'posix':
            os.chmod(backup / 'traffic.sqlite3', 0o600)
        write(self.journal, old)
        try:
            write(self.state / 'settings.json', new_settings)
            self.manager._install_config(candidate)
            self.restart()
            probe()
            self.manager.collect_stats(strict=True)
            if self.protected() != protected or load(self.state / 'settings.json') != new_settings:
                raise RuntimeError('Protected user data or server settings changed during migration.')
            if load(self.manager.config) != candidate:
                raise RuntimeError('Xray config changed during migration.')
            totals = self.stats_totals()
            if any(k not in totals or any(a > b for a, b in zip(v, totals[k])) for k, v in baseline.items()):
                raise RuntimeError('Stored traffic counters decreased.')
            remove_journal(self.journal)
        except Exception as error:
            try:
                self.recover()
            except Exception as rollback:
                raise RuntimeError('Migration and rollback failed; journal retained. Inspect journalctl and backups.') from rollback
            raise RuntimeError('Migration failed; old settings and Xray config restored.') from error
        return backup

    def stats_totals(self):
        with closing(sqlite3.connect(self.state / 'traffic.sqlite3')) as db:
            return {row[0]: row[1:] for row in db.execute('SELECT id, upload, download FROM traffic')}
