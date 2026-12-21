from pathlib import Path
import sys
import unittest
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from panel import create_app
from panel_setup import password_hash


class PanelFeatureTests(unittest.TestCase):
    def setUp(self):
        self.prefix = '/manage-' + 'b' * 32
        self.origin = 'https://vpn.example.com'
        self.password = 'example-test-password-123'
        auth = dict(username='admin', salt='01' * 16, secret='test-secret',
            domain='vpn.example.com', panel_path=self.prefix)
        auth['password_hash'] = password_hash(self.password, auth['salt'])
        self.data = dict(newyear=False, html='<h1>Test</h1>', outbound='8.8.8.8', job=None)
        self.calls = []
        def transport(message):
            self.calls.append(message)
            action = message['action']
            if action == 'list':
                return []
            if action == 'vpn_ports':
                self.data.update(port=message['port'], backup_port=message['backup_port'])
                return dict(ok=True)
            if action == 'torrent_policy':
                self.data['block_torrents'] = message['enabled']
                return dict(ok=True)
            if action == 'torrent_exception':
                return dict(ok=True)
            if action == 'appearance_save':
                self.data['newyear'] = message['newyear']
            if action.startswith('appearance_'):
                return dict(newyear=self.data['newyear'])
            if action == 'cover_save':
                self.data['html'] = message['html']
            if action.startswith('cover_'):
                return dict(html=self.data['html'])
            if action == 'outbound_info':
                return dict(inbound_ip='9.9.9.9', outbound_ip=self.data['outbound'], job=self.data['job'],
                            port=self.data.get('port', 443), backup_port=self.data.get('backup_port', 0),
                            block_torrents=self.data.get('block_torrents', False))
            if action == 'outbound_start':
                self.data['job'] = dict(id=message['id'], status='pending', message='Checking')
                return dict(ok=True)
            if action == 'outbound_status':
                return self.data['job']
            raise RuntimeError('Unexpected command')
        app = create_app(auth, transport)
        app.config['TESTING'] = True
        self.client = app.test_client()
        self.get('/login')

    def get(self, path):
        return self.client.get(self.prefix + path, base_url=self.origin)

    def csrf(self):
        with self.client.session_transaction(path=self.prefix + '/', base_url=self.origin) as session:
            return session['csrf']

    def post(self, path, data, **kwargs):
        return self.client.post(self.prefix + path, base_url=self.origin, data=dict(csrf=self.csrf(), **data), **kwargs)

    def login(self):
        self.get('/login')
        self.assertEqual(self.post('/login', dict(username='admin', password=self.password)).status_code, 303)

    def test_sections_need_login_and_have_navigation(self):
        for path in ('/network', '/cover', '/appearance'):
            self.assertEqual(self.get(path).status_code, 302)
        self.login()
        self.assertEqual(self.get('/appearance').status_code, 303)
        for path in ('/', '/network', '/cover'):
            result = self.get(path)
            self.assertEqual(result.status_code, 200)
            self.assertIn('Сайт-заглушка', result.get_data(as_text=True))
            self.assertIn('aria-current="page"', result.get_data(as_text=True))
            self.assertIn('role="switch"', result.get_data(as_text=True))
            self.assertNotIn('>Оформление</a>', result.get_data(as_text=True))

    def test_port_form_protected_validated_and_applied_once(self):
        path = '/network/ports'
        self.login()
        self.assertEqual(self.get(path).status_code, 405)
        self.assertEqual(self.client.post(self.prefix + path, base_url=self.origin, data={'port': 443}).status_code, 403)
        self.assertEqual(self.post(path, dict(port=443), headers={'Origin': 'https://other.invalid'}).status_code, 403)
        for data in ({}, dict(port=[443, 445]), dict(port=80), dict(port=0), dict(port='65536'),
                     dict(port=443, backup_port=50000), dict(port=443, backup_enabled='on'),
                     dict(port=443, backup_enabled='on', backup_port=443), dict(port='2e4'),
                     dict(port=443, backup_enabled='on', backup_port=0)):
            self.assertEqual(self.post(path, data).status_code, 400)
        for values in [dict(port=48000, backup_enabled='on', backup_port=443), dict(port=443)]:
            data = dict(values, operation_id=str(uuid.uuid4()))
            self.assertEqual(self.post(path, data).json['status'], 'success')
            self.assertEqual(self.post(path, data).status_code, 409)
            self.assertEqual(self.calls[-1], dict(action='vpn_ports', port=values['port'],
                                                backup_port=values.get('backup_port', 0)))
            html = self.get('/network').get_data(as_text=True)
            self.assertIn(f'Основной · TCP {values["port"]}', html)
            self.assertEqual(html.count('data-check-port='), 2 if 'backup_port' in values else 1)

    def test_torrent_warning_in_confirmation_and_enabled_state(self):
        self.login()
        warning = 'Фильтр не гарантирует блокировку всего торрент-трафика.'
        for enabled in (False, True, False):
            if self.data.get('block_torrents', False) != enabled:
                self.assertEqual(self.post('/network/torrents', dict(enabled='on' if enabled else 'off')).status_code, 303)
            html = self.get('/network').get_data(as_text=True)
            confirmation = html.split('id="torrent-policy"', 1)[1].split('data-confirm="', 1)[1].split('"', 1)[0]
            description = html.split('id="torrent-description"', 1)[1].split('</p>', 1)[0]
            self.assertIn('aria-describedby="torrent-description"', html)
            self.assertEqual(warning in confirmation, not enabled)
            self.assertEqual(warning in description, enabled)
            self.assertIn('переподключиться', confirmation)

    def test_torrent_switches_are_explicit_protected_and_sent_once(self):
        key = str(uuid.uuid4())
        self.login()
        for path, action in [('/network/torrents', 'torrent_policy'), ('/key/' + key + '/torrents', 'torrent_exception')]:
            self.assertEqual(self.get(path).status_code, 405)
            self.assertEqual(self.client.post(self.prefix + path, base_url=self.origin,
                data=dict(enabled='on')).status_code, 403)
            self.assertEqual(self.post(path, dict(enabled='on'), headers={'Origin': 'https://other.example'}).status_code, 403)
            for data in ({}, dict(enabled='yes'), dict(enabled=['on', 'off'])):
                self.assertEqual(self.post(path, data).status_code, 400)
            for value in ('on', 'off'):
                data = dict(enabled=value, operation_id=str(uuid.uuid4()))
                self.assertEqual(self.post(path, data).json['status'], 'success')
                self.assertEqual(self.post(path, data).status_code, 409)
                self.assertEqual(self.calls[-1]['action'], action)
                self.assertIs(self.calls[-1]['enabled'], value == 'on')
                if action == 'torrent_exception':
                    self.assertEqual(self.calls[-1]['id'], key)
            self.assertEqual(sum(m['action'] == action for m in self.calls), 2)

    def test_network_is_async_session_owned_and_rejects_bad_ips_and_csrf(self):
        self.login()
        identifier = str(uuid.uuid4())
        for value in ('127.0.0.1', '8.8.8.8;reboot', '::1'):
            self.assertEqual(self.post('/network', dict(outbound=value, operation_id=identifier)).status_code, 400)
        self.assertEqual(self.post('/network', dict(outbound='8.8.4.4', operation_id=identifier),
            headers={'Origin': 'https://evil.example'}).status_code, 403)
        result = self.post('/network', dict(outbound='8.8.4.4', operation_id=identifier))
        self.assertEqual(result.json['status'], 'pending')
        self.assertEqual(self.get('/operation/' + identifier).json['status'], 'pending')
        self.data['job'].update(status='success', message='Changed')
        self.assertEqual(self.get('/operation/' + identifier).json['status'], 'success')
        self.assertEqual(self.post('/network', dict(outbound='8.8.4.4', operation_id=identifier)).status_code, 409)
        self.assertEqual(sum(m['action'] == 'outbound_start' for m in self.calls), 1)
        self.post('/logout', {})
        self.login()
        self.assertEqual(self.get('/operation/' + identifier).status_code, 404)

    def test_cover_is_escaped_large_form_supported_and_theme_is_optional(self):
        self.login()
        html = '<script>alert(1)</script><style>body{color:red}</style>'
        self.assertEqual(self.post('/cover', dict(html=html)).status_code, 303)
        result = self.get('/cover').get_data(as_text=True)
        self.assertIn('&lt;script&gt;', result)
        self.assertNotIn('<script>alert(1)', result)
        self.assertEqual(self.post('/cover', dict(html='Ж' * 110000)).status_code, 303)
        self.assertEqual(self.post('/cover', dict(html='x' * 262145)).status_code, 400)
        self.assertNotIn('class="newyear"', self.get('/').get_data(as_text=True))
        self.assertEqual(self.post('/appearance', dict(newyear='on')).status_code, 303)
        self.assertIn('class="newyear"', self.get('/').get_data(as_text=True))
        self.assertEqual(self.post('/appearance', {}).status_code, 303)
        self.assertNotIn('class="newyear"', self.get('/').get_data(as_text=True))


if __name__ == '__main__':
    unittest.main()
