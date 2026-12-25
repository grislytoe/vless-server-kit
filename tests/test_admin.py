import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from admin import Manager, validate_clients
from config import DEFAULTS, server_config, write
from panel_setup import password_hash


class AdminTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.credentials = dict(uuid=str(uuid.uuid4()), private_key='A' * 43,
            public_key='B' * 43, short_id='1234567890abcdef', path='/test-path')
        write(self.root / 'settings.json', DEFAULTS)
        write(self.root / 'credentials.json', self.credentials)
        self.config = self.root / 'config.json'
        write(self.config, server_config(DEFAULTS, self.credentials))
        self.calls = []

        def runner(command, **kwargs):
            self.calls.append(command)
            return subprocess.CompletedProcess(command, 0)

        self.manager = Manager(self.root, self.config, runner)
        # Tests run without elevated privileges even in root-owned containers.
        self.manager._install_config = lambda data: write(self.config, data)
        self.manager.initialize()

    def test_block_statistics_before_first_sample_survive_revocation_and_follow_deletion(self):
        import time
        key = self.credentials['uuid']
        dispatch = self.manager._dispatch
        def stats():
            return dispatch(dict(action='statistics'))
        self.assertEqual(stats()[key]['torrent'], dict(total=0, day=0, last=None))
        event = dict(inboundTag='vless-xhttp', outboundTag='block-bittorrent',
                     protocol='bittorrent', network='tcp', email=key, ts=int(time.time()))
        self.manager.events.record(event)
        row = stats()[key]
        self.assertEqual(row['torrent'], dict(total=1, day=1, last=event['ts']))
        self.assertNotIn('link', row)
        dispatch(dict(action='deactivate', id=key))
        self.assertFalse(stats()[key]['active'])
        self.assertEqual(stats()[key]['torrent'], row['torrent'])
        dispatch(dict(action='delete', id=key))
        self.assertEqual(stats(), {})

    def test_add_revoke_delete_and_no_private_key_in_list(self):
        original = self.credentials['uuid']
        self.manager._dispatch(dict(action='add', name='Laptop'))
        clients = self.manager._dispatch(dict(action='list'))
        self.assertEqual(len(clients), 2)
        self.assertNotIn('private_key', json.dumps(clients))
        self.assertTrue(all(c['link'].startswith('vless://') for c in clients))
        (self.root / 'client.txt').write_text('old link')
        self.manager._dispatch(dict(action='deactivate', id=original))
        users = json.loads(self.config.read_text())['inbounds'][0]['settings']['clients']
        self.assertEqual(users, [dict(id=clients[1]['id'], email=clients[1]['id'])])
        self.assertFalse((self.root / 'client.txt').exists())
        clients = self.manager._dispatch(dict(action='list'))
        self.assertEqual(clients[0]['link'], '')
        self.manager._dispatch(dict(action='delete', id=clients[1]['id']))
        self.assertEqual(json.loads(self.config.read_text())['inbounds'][0]['settings']['clients'], [])
        self.assertGreaterEqual(sum(c == ['systemctl', 'restart', 'xray'] for c in self.calls), 3)

    def test_first_and_new_keys_have_independent_default_limits(self):
        self.manager._dispatch(dict(action='add', name='Phone'))
        clients = self.manager.initialize()
        self.assertEqual([v['limit_mbps'] for v in clients], [100, 100])
        rules = json.loads(self.config.read_text())['routing']['rules']
        self.assertEqual([(r['user'], r['outboundTag']) for r in rules],
                         [([v['id']], f'limit-{i}-100') for i, v in enumerate(clients)])

    def test_install_only_migrates_missing_limits_and_respects_opt_out(self):
        first = self.manager.initialize()[0]
        first.pop('limit_mbps')
        old = [first, dict(first, id=str(uuid.uuid4()), limit_mbps=250, allow_torrents=True),
               dict(first, id=str(uuid.uuid4()), active=False, limit_mbps=15)]
        write(self.root / 'clients.json', old)
        self.assertEqual(self.manager.initialize(), old)
        self.manager.initialize_for_install()
        self.assertEqual(self.manager.initialize(), [dict(first, limit_mbps=100), *old[1:]])
        self.manager._dispatch(dict(action='limit', id=first['id'], limit_mbps=0))
        self.manager.initialize_for_install()
        self.assertEqual(self.manager.initialize(), [dict(first, limit_mbps=0), *old[1:]])
        self.assertEqual([r['user'] for r in json.loads(self.config.read_text())['routing']['rules']],
                         [[old[1]['id']]])

    def test_limit_is_per_key_preserves_link_and_skips_noop_restart(self):
        self.manager._dispatch(dict(action='add', name='Phone'))
        before = self.manager._dispatch(dict(action='list'))
        key = before[0]['id']
        for index, rate in enumerate((16, 8)):
            self.manager._dispatch(dict(action='limit', id=before[index]['id'], limit_mbps=rate))
        saved = self.manager._dispatch(dict(action='list'))
        self.assertEqual([v['link'] for v in saved], [v['link'] for v in before])
        config = json.loads(self.config.read_text())
        self.assertEqual(len(config['outbounds']), 3)
        self.assertEqual([r['user'][0] for r in config['routing']['rules']], [v['id'] for v in before])
        self.assertEqual(config['inbounds'][1]['listen'], '/run/xray-stats/limit.sock')
        self.assertNotIn(config['outbounds'][1]['settings']['id'], json.dumps(saved))
        self.calls.clear()
        self.manager._dispatch(dict(action='limit', id=key, limit_mbps=16))
        self.assertFalse(self.calls)
        self.manager._dispatch(dict(action='limit', id=key, limit_mbps=0))
        self.manager._dispatch(dict(action='deactivate', id=before[1]['id']))
        self.assertNotIn('routing', json.loads(self.config.read_text()))
        with self.assertRaises(ValueError):
            self.manager._dispatch(dict(action='limit', id=before[1]['id'], limit_mbps=5))

    def test_torrents_precedence_exceptions_and_new_keys(self):
        dispatch = self.manager._dispatch
        def current():
            return json.loads(self.config.read_text())
        key = self.credentials['uuid']
        original = dispatch(dict(action='list'))[0]['link']
        exception = dict(action='torrent_exception', id=key, enabled=True)
        policy = dict(action='torrent_policy', enabled=True)
        dispatch(exception)
        self.assertFalse(self.calls)
        dispatch(policy)
        self.assertFalse(current()['inbounds'][0]['sniffing']['enabled'])
        dispatch(dict(action='add', name='default'))
        other = self.manager.initialize()[1]['id']
        for target in (key, other):
            dispatch(dict(action='limit', id=target, limit_mbps=20))
        cfg = current()
        self.assertTrue(cfg['inbounds'][0]['sniffing']['enabled'])
        self.assertNotIn('sniffing', cfg['inbounds'][1])
        rules = cfg['routing']['rules']
        self.assertEqual(rules[0], dict(inboundTag=['vless-xhttp'], user=[other],
            protocol=['bittorrent'], outboundTag='block-bittorrent',
            webhook=dict(url='/run/vless-events/block.sock', deduplication=0)))
        self.assertEqual([r['user'][0] for r in rules[1:]], [key, other])
        self.assertTrue(all(r['outboundTag'].startswith('limit-') for r in rules[1:]))
        self.assertEqual(cfg['outbounds'][-1]['protocol'], 'blackhole')
        self.calls.clear()
        dispatch(policy)
        dispatch(exception)
        self.assertFalse(self.calls)
        dispatch(dict(policy, enabled=False))
        self.assertFalse(current()['inbounds'][0]['sniffing']['enabled'])
        self.assertEqual(len(current()['routing']['rules']), 2)
        dispatch(policy)
        self.assertEqual(current()['routing']['rules'][0]['user'], [other])
        dispatch(dict(exception, enabled=False))
        self.assertEqual(current()['routing']['rules'][0]['user'], [key, other])
        self.assertEqual(dispatch(dict(action='list'))[0]['link'], original)
        dispatch(dict(action='deactivate', id=key))
        self.assertEqual(current()['routing']['rules'][0]['user'], [other])
        with self.assertRaises(ValueError):
            dispatch(exception)

    def test_torrents_refuse_malformed_policy(self):
        for value in (0, 1, None, 'true', [], {}):
            for action in ('torrent_exception', 'torrent_policy'):
                with self.assertRaises(ValueError):
                    self.manager._dispatch(dict(action=action, enabled=value, id=self.credentials['uuid']))
            with self.assertRaises(ValueError):
                validate_clients([dict(self.manager.initialize()[0], allow_torrents=value)])
            with self.assertRaises(ValueError):
                server_config(dict(DEFAULTS, block_torrents=value), self.credentials)
        self.assertFalse(self.calls)

    def test_ports_busy_before_restart_swap_revoke_and_rollback(self):
        import socket
        from probe import available_port
        settings = self.root / 'settings.json'
        write(settings, dict(DEFAULTS, inbound_ip='127.0.0.1', panel_path='/manage-' + 'a'*32))
        dispatch = self.manager._dispatch
        def ports(primary, backup=0):
            return dispatch(dict(action='vpn_ports', port=primary, backup_port=backup))
        def row():
            return dispatch(dict(action='list'))[0]
        self.manager.verify_ports = lambda s: None
        original = row()['link']
        with socket.socket() as busy:
            busy.bind(('127.0.0.1', 0))
            busy.listen()
            self.assertFalse(ports(443, busy.getsockname()[1])['ok'])
            self.assertFalse(self.calls)
        backup = available_port()
        self.assertTrue(ports(443, backup)['ok'])
        self.assertEqual(row()['link'], original)
        self.assertIn(f':{backup}?', row()['backup_link'])
        write(self.root / 'client.txt', original)
        write(self.root / 'client.json', {})
        self.assertTrue(ports(backup, 443)['ok'])
        self.assertEqual(row()['link'], original.replace(':443?', f':{backup}?'))
        self.assertEqual(json.loads((self.root / 'client.json').read_text())['outbounds'][0]['settings']['vnext'][0]['port'], backup)
        saved = [settings, self.config, self.root/'client.txt', self.root/'client.json']
        before = [f.read_bytes() for f in saved]
        def fail(s):
            raise OSError('TLS failure')
        self.manager.verify_ports = fail
        with self.assertRaises(OSError):
            ports(443)
        self.assertEqual(before, [f.read_bytes() for f in saved])
        self.assertFalse((self.root/'pending.json').exists())
        self.manager.verify_ports = lambda s: None
        self.assertTrue(ports(443)['ok'])
        self.assertNotIn('backup_link', row())
        self.assertEqual(row()['link'], original)
        dispatch(dict(action='deactivate', id=self.credentials['uuid']))
        ports(443, backup)
        self.assertNotIn('backup_link', row())
        self.assertFalse((self.root/'client.txt').exists())

    def test_torrents_restart_failure_and_boot_recovery(self):
        before = json.loads(self.config.read_text())
        previous = self.manager.initialize()
        def fail_once(command, **kwargs):
            if command == ['systemctl', 'restart', 'xray'] and not self.calls:
                self.calls.append(command)
                raise subprocess.CalledProcessError(1, command)
            return subprocess.CompletedProcess(command, 0)
        self.manager.runner = fail_once
        with self.assertRaises(subprocess.CalledProcessError):
            self.manager._dispatch(dict(action='torrent_policy', enabled=True))
        self.assertEqual(before, json.loads(self.config.read_text()))
        self.assertEqual(DEFAULTS, json.loads((self.root / 'settings.json').read_text()))
        self.manager._dispatch(dict(action='torrent_policy', enabled=True))
        write(self.root / 'pending.json', dict(config=before, clients=previous, settings=DEFAULTS))
        self.manager.runner = lambda *a, **k: self.fail('Restart requested during boot')
        self.manager.recover_clients(restart=False)
        self.assertEqual(before, json.loads(self.config.read_text()))
        self.assertEqual(DEFAULTS, json.loads((self.root / 'settings.json').read_text()))
        self.assertFalse((self.root / 'pending.json').exists())

    def test_bad_limit_rejected_before_restart(self):
        key = self.credentials['uuid']
        for rate in (True, 1.5, None, -1, 10001, '50'):
            with self.subTest(rate=rate), self.assertRaises(ValueError):
                self.manager._dispatch(dict(action='limit', id=key, limit_mbps=rate))
        with self.assertRaises(ValueError):
            self.manager._dispatch(dict(action='limit', id=key))
        self.assertFalse(self.calls)

    def test_validation_failure_leaves_files_untouched(self):
        before = self.config.read_bytes()
        clients_before = (self.root / 'clients.json').read_bytes()
        def fail(*args, **kwargs):
            raise subprocess.CalledProcessError(1, args[0])
        self.manager.runner = fail
        with self.assertRaises(subprocess.CalledProcessError):
            self.manager._dispatch(dict(action='add', name='Invalid config'))
        self.assertEqual(before, self.config.read_bytes())
        self.assertEqual(clients_before, (self.root / 'clients.json').read_bytes())
        self.assertFalse((self.root / 'pending.json').exists())

    def test_failed_restart_rolls_back(self):
        before = self.config.read_bytes()
        clients_before = (self.root / 'clients.json').read_bytes()
        def fail_once(command, **kwargs):
            if command == ['systemctl', 'restart', 'xray'] and not self.calls:
                self.calls.append(command)
                raise subprocess.CalledProcessError(1, command)
            return subprocess.CompletedProcess(command, 0)
        self.manager.runner = fail_once
        with self.assertRaises(subprocess.CalledProcessError):
            self.manager._dispatch(dict(action='add', name='Failed restart'))
        self.assertEqual(before, self.config.read_bytes())
        self.assertEqual(clients_before, (self.root / 'clients.json').read_bytes())
        self.assertFalse((self.root / 'pending.json').exists())

    def test_crash_journal_restores_old_config_and_clients(self):
        old_config = json.loads(self.config.read_text())
        old_clients = self.manager.initialize()
        write(self.root / 'pending.json', dict(config=old_config, clients=old_clients))
        write(self.config, {'broken': True})
        write(self.root / 'clients.json', [])
        self.manager.recover()
        self.assertEqual(json.loads(self.config.read_text()), old_config)
        self.assertEqual(self.manager.initialize(), old_clients)

    def test_rejects_unknown_operations_and_bad_clients(self):
        for request in (dict(action='run', command='anything'), dict(action='add', name=''),
                        dict(action='add', name='a\nb'), dict(action='delete', id='bad')):
            with self.subTest(request=request), self.assertRaises(ValueError):
                self.manager._dispatch(request)
        clients = self.manager.initialize()
        with self.assertRaises(ValueError):
            validate_clients(clients + copy.deepcopy(clients))

    def test_password_change_checks_old_password_and_preserves_vpn(self):
        path = self.root / 'admin.json'
        password, salt = 'original-test-password-123', '01' * 16
        auth = dict(username='admin', salt=salt, password_hash=password_hash(password, salt),
                    secret='test-session-secret', domain='vpn.example.test', panel_path='/manage-test')
        write(path, auth)
        self.manager.auth_path = path
        clients_before = (self.root / 'clients.json').read_bytes()
        for current, new in (('wrong', 'new-test-password-456'), (password, 'short')):
            result = self.manager._dispatch(dict(action='change_password', current_password=current, new_password=new))
            self.assertFalse(result['ok'])
            self.assertEqual(json.loads(path.read_text()), auth)
        new_password = 'new-test-password-456'
        self.assertTrue(self.manager._dispatch(dict(action='change_password', current_password=password, new_password=new_password))['ok'])
        saved = json.loads(path.read_text())
        self.assertEqual((saved['scrypt_n'], saved['scrypt_p']), (32768, 3))
        self.assertEqual(saved['password_hash'], password_hash(new_password, saved['salt'], 32768, 3))
        self.assertEqual(saved['secret'], auth['secret'])
        self.assertEqual(saved['username'], auth['username'])
        self.assertTrue(saved['version'])
        self.assertNotIn(new_password, path.read_text())
        self.assertEqual(clients_before, (self.root / 'clients.json').read_bytes())
        self.assertEqual(self.calls, [])


if __name__ == '__main__':
    unittest.main()
