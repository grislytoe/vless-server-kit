"""Exercise the durable migration, including writes/restart/probe failures and crashes."""
import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from admin import Manager
from config import DEFAULTS, client_url, server_config, write
from network_transaction import OutboundTransaction
from traffic_stats import TrafficStore
from update_guard import capture, verify
from change_outbound import public_ipv4


class OutboundTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.settings = dict(DEFAULTS, panel_path='/manage-' + 'a' * 32)
        self.credentials = dict(uuid=str(uuid.uuid4()), private_key='A' * 43,
            public_key='B' * 43, short_id='1234567890abcdef', path='/unchanged')
        self.clients = [dict(id=self.credentials['uuid'], name='Active', active=True),
            dict(id=str(uuid.uuid4()), name='Revoked', active=False)]
        for name, value in [('settings', self.settings), ('credentials', self.credentials), ('clients', self.clients)]:
            write(self.root / (name + '.json'), value)
        self.auth = self.root / 'admin.json'
        write(self.auth, dict(username='admin', salt='ab' * 16, password_hash='cd' * 32,
            secret='ef' * 32, domain=self.settings['domain'], panel_path=self.settings['panel_path']))
        self.config = self.root / 'config.json'
        self.old_config = server_config(self.settings, self.credentials, self.clients)
        write(self.config, self.old_config)
        self.calls = []
        self.manager = Manager(self.root, self.config, self.runner, self.auth)
        self.manager.cover = self.root / 'index.html'
        self.manager.cover.write_text('<h1>Original</h1>', encoding='utf-8')
        self.manager._install_config = lambda data: write(self.config, data)
        self.manager.collect_stats = self.collect
        self.store = TrafficStore(self.root / 'traffic.sqlite3')
        self.store.collect([v['id'] for v in self.clients], 'old',
            {self.clients[0]['id']: dict(uplink=1234, downlink=5678)}, now=100)
        self.transaction = OutboundTransaction(self.manager)
        self.before = capture(self.root, self.auth)

    def runner(self, command, **kwargs):
        self.calls.append(command)
        return subprocess.CompletedProcess(command, 0)

    def collect(self, strict=False):
        pass  # The fixture already contains a persisted sample; integration tests use the real API.

    def change(self, preflight=lambda *args: None, probe=lambda: None):
        return self.transaction.change('8.8.4.4', preflight, probe)

    def assert_restored(self):
        self.assertEqual(json.loads((self.root / 'settings.json').read_text()), self.settings)
        self.assertEqual(json.loads(self.config.read_text()), self.old_config)
        verify(self.before, capture(self.root, self.auth))
        self.assertEqual(self.store.read(now=100)[self.clients[0]['id']]['download'], 5678)

    def test_change_keeps_keys_revocations_links_stats_and_future_updates(self):
        seen = []
        backup = self.change(preflight=lambda *args: seen.append(args))
        self.assertEqual(seen, [(self.settings['domain'], self.settings['inbound_ip'], '8.8.4.4')])
        after = capture(self.root, self.auth)
        expected = copy.deepcopy(self.before)
        expected['settings']['outbound_ip'] = '8.8.4.4'
        verify(expected, after)  # Normal updater continues to enforce this NEW identity.
        with self.assertRaises(ValueError):
            verify(self.before, after)  # Update guard has no general migration exemption.
        self.assertEqual(client_url(self.settings, self.credentials), client_url(after['settings'], self.credentials))
        self.assertEqual(self.store.read(now=100)[self.clients[0]['id']]['download'], 5678)
        self.assertTrue((backup / 'traffic.sqlite3').exists())
        self.assertFalse(self.transaction.journal.exists())
        self.manager.apply(self.clients + [dict(id=str(uuid.uuid4()), name='New', active=True)])
        self.assertEqual(json.loads(self.config.read_text())['outbounds'][0]['sendThrough'], '8.8.4.4')

    def test_policy_survives_outbound_change(self):
        self.manager._dispatch(dict(action='torrent_policy', enabled=True))
        self.change()
        self.assertTrue(capture(self.root, self.auth)['settings']['block_torrents'])
        cfg = json.loads(self.config.read_text())
        self.assertEqual(cfg['outbounds'][0]['sendThrough'], '8.8.4.4')
        self.assertEqual(cfg['routing']['rules'][0]['user'], [self.credentials['uuid']])

    def test_preflight_bad_config_or_stats_failure_changes_nothing(self):
        for failure in ('network', 'xray', 'stats'):
            with self.subTest(failure=failure):
                def fail(*args, **kwargs):
                    raise RuntimeError(failure)
                with patch.object(self.manager, 'runner', fail if failure == 'xray' else self.runner), \
                     patch.object(self.manager, 'collect_stats', fail if failure == 'stats' else self.collect):
                    with self.assertRaises(RuntimeError):
                        self.change(preflight=fail if failure == 'network' else lambda *args: None)
                self.assert_restored()
                self.assertFalse(self.transaction.journal.exists())

    def test_write_restart_and_probe_failure_restore_both_files(self):
        for failure in ('write', 'restart', 'probe'):
            with self.subTest(failure=failure):
                failed = []
                def install(data):
                    if failure == 'write' and not failed:
                        failed.append(True)
                        raise OSError('injected write failure')
                    write(self.config, data)
                def runner(command, **kwargs):
                    if failure == 'restart' and command == ['systemctl', 'restart', 'xray'] and not failed:
                        failed.append(True)
                        raise subprocess.CalledProcessError(1, command)
                    return self.runner(command, **kwargs)
                def probe():
                    if failure == 'probe':
                        raise RuntimeError('exit or UDP check failed')
                with patch.object(self.manager, '_install_config', install), patch.object(self.manager, 'runner', runner):
                    with self.assertRaisesRegex(RuntimeError, 'old settings and Xray config restored'):
                        self.change(probe=probe)
                self.assert_restored()
                self.assertFalse(self.transaction.journal.exists())

    def test_power_loss_between_file_writes_is_recovered_by_manager(self):
        def power_loss(data):
            raise KeyboardInterrupt('simulated process death')
        with patch.object(self.manager, '_install_config', power_loss), self.assertRaises(KeyboardInterrupt):
            self.change()
        self.assertTrue(self.transaction.journal.exists())
        self.assertEqual(json.loads((self.root / 'settings.json').read_text())['outbound_ip'], '8.8.4.4')
        self.manager.recover()
        self.assert_restored()

    def test_rollback_failure_retains_journal_and_boot_recovery_does_not_start_xray(self):
        def fail(*args, **kwargs):
            raise OSError('disk unavailable')
        with patch.object(self.manager, '_install_config', fail), self.assertRaisesRegex(RuntimeError, 'journal retained'):
            self.change()
        self.assertTrue(self.transaction.journal.exists())
        self.calls.clear()
        self.assertTrue(self.transaction.recover(restart=False))
        self.assertEqual(self.calls, [])
        self.assert_restored()

    def test_empty_keys_no_creation_and_unknown_config_refused(self):
        write(self.root / 'clients.json', [])
        self.change()
        self.assertEqual(json.loads((self.root / 'clients.json').read_text()), [])
        with self.assertRaisesRegex(ValueError, 'already configured'):
            self.change()
        cfg = json.loads(self.config.read_text())
        cfg['outbounds'][0]['sendThrough'] = '9.9.9.9'
        write(self.config, cfg)
        with self.assertRaisesRegex(ValueError, 'differ'):
            self.transaction.change('8.8.8.8', lambda *args: None, lambda: None)

    def test_bad_public_sources_and_web_rpc_are_rejected(self):
        for value in ('127.0.0.1', '::1', '10.0.0.1', '8.8.8.8;reboot', '--help'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                public_ipv4(value)
        with self.assertRaises(ValueError):
            self.manager._dispatch(dict(action='change_outbound', outbound='8.8.4.4'))
        self.assert_restored()

    def test_cover_atomic_save_backup_limits_and_no_vpn_restart(self):
        self.manager._dispatch(dict(action='cover_save', html='<html><style>body{color:red}</style><h1>New</h1></html>'))
        self.assertIn('New', self.manager._dispatch(dict(action='cover_get'))['html'])
        self.assertEqual(next((self.root / 'backups').glob('cover-*')).read_text(), '<h1>Original</h1>')
        current = self.manager.cover.read_bytes()
        for html in ('', 'bad\x00', 'x' * 262145, None):
            with self.assertRaises(ValueError):
                self.manager._dispatch(dict(action='cover_save', html=html))
        self.assertEqual(current, self.manager.cover.read_bytes())
        with patch('admin.write', side_effect=OSError('injected disk error')), self.assertRaises(OSError):
            self.manager._dispatch(dict(action='cover_save', html='<h1>Should fail</h1>'))
        self.assertEqual(current, self.manager.cover.read_bytes())
        self.assertEqual(self.calls, [])
        self.assert_restored()

    def test_theme_persists_without_affecting_vpn_and_bad_rpc_sources_fail(self):
        self.assertFalse(self.manager._dispatch(dict(action='appearance_get'))['newyear'])
        self.manager._dispatch(dict(action='appearance_save', newyear=True))
        expected = copy.deepcopy(self.before)
        expected['settings']['panel_newyear'] = True
        verify(expected, capture(self.root, self.auth))
        self.assertTrue(self.manager._dispatch(dict(action='appearance_get'))['newyear'])
        with self.assertRaises(ValueError):
            self.manager._dispatch(dict(action='appearance_save', newyear='yes'))
        for value in ('127.0.0.1', '8.8.8.8;reboot', self.settings['inbound_ip']):
            with self.assertRaises(ValueError):
                self.manager._dispatch(dict(action='outbound_start', outbound=value, id=str(uuid.uuid4())))
        self.assertEqual(self.calls, [])

    def test_job_status_is_readable_without_global_lock_and_has_no_keys(self):
        identifier = str(uuid.uuid4())
        write(self.root / 'outbound-job.json', dict(id=identifier, status='pending', message='Checking', outbound='8.8.4.4'))
        with patch.object(self.manager, '_locked_dispatch', side_effect=AssertionError('lock should not be needed')):
            self.assertEqual(self.manager.dispatch(dict(action='outbound_status', id=identifier))['status'], 'pending')
            with self.assertRaises(ValueError):
                self.manager.dispatch(dict(action='outbound_status', id=str(uuid.uuid4())))


if __name__ == '__main__':
    unittest.main()
