"""Real browser regression: native HTML forms must keep a same-origin Origin."""
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import threading
import uuid
import io
import hmac
from PIL import Image
import zxingcpp
import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from panel import create_app
from panel_setup import password_hash
from probe import available_port
from werkzeug.serving import make_server, WSGIRequestHandler
from playwright.sync_api import sync_playwright, expect
from config import DEFAULTS, client_url


class QuietHandler(WSGIRequestHandler):
    def log(self, *args, **kwargs):
        pass  # Do not log session paths.


def scan_preview(image):
    # A lazy image in a newly opened details element may already have a
    # visible border and alt text while the PNG is still being generated.
    image.scroll_into_view_if_needed()
    image.evaluate('(img) => img.decode()')
    pixels = np.asarray(Image.open(io.BytesIO(image.screenshot())).convert('RGB'))
    result = zxingcpp.read_barcode(pixels)
    assert result is not None, f'Unable to scan rendered QR of size {pixels.shape[:2]}'
    return result.text


def main():
    port = available_port()
    prefix = '/manage-' + secrets.token_hex(16)
    password, salt = secrets.token_urlsafe(32), secrets.token_hex(16)
    auth = dict(username='browser-test', salt=salt, secret=secrets.token_hex(32),
                password_hash=password_hash(password, salt), domain=f'127.0.0.1:{port}', panel_path=prefix)
    clients = []
    traffic = [1048576]
    blocks = dict(total=0, day=0, last=None)
    preferences = dict(block_torrents=False, newyear=False, html='<h1>Original cover</h1>', outbound='8.8.8.8')
    job = {}
    def transport(message):
        if message['action'] == 'appearance_get':
            return dict(newyear=preferences['newyear'])
        if message['action'] == 'appearance_save':
            preferences['newyear'] = message['newyear']
            return dict(newyear=preferences['newyear'])
        if message['action'] == 'cover_get':
            return dict(html=preferences['html'])
        if message['action'] == 'cover_save':
            preferences['html'] = message['html']
            return dict(ok=True)
        if message['action'] == 'torrent_policy':
            preferences['block_torrents'] = message['enabled']
            return dict(ok=True)
        if message['action'] == 'torrent_exception':
            next(v for v in clients if v['id'] == message['id'])['allow_torrents'] = message['enabled']
            return dict(ok=True)
        if message['action'] == 'vpn_ports':
            preferences.update(port=message['port'], backup_port=message['backup_port'])
            for item in clients:
                item['port'] = message['port']
                item['backup_port'] = message['backup_port']
                main = item['link'].split('?')[0]
                item['link'] = item['link'].replace(main, main.rsplit(':', 1)[0] + ':' + str(message['port']))
                if message['backup_port']:
                    item['backup_link'] = item['link'].replace(':' + str(message['port']) + '?',
                        ':' + str(message['backup_port']) + '?') + '-backup'
                else:
                    item.pop('backup_link', None)
            return dict(ok=True)
        if message['action'] == 'outbound_info':
            return dict(inbound_ip='9.9.9.9', outbound_ip=preferences['outbound'],
                        port=preferences.get('port', 443), backup_port=preferences.get('backup_port', 0),
                        block_torrents=preferences['block_torrents'], job=job or None)
        if message['action'] == 'outbound_start':
            job.update(id=message['id'], status='success', message='Исходящий IP изменён. Ключи и статистика сохранены.')
            preferences['outbound'] = message['outbound']
            return dict(ok=True)
        if message['action'] == 'outbound_status':
            return job
        if message['action'] == 'list':
            return [dict(c, block_torrents=preferences['block_torrents']) for c in clients]
        if message['action'] == 'statistics':
            return {v['id']: dict(upload=traffic[0], download=2097152, online=v['active'],
                                 name=v['name'], active=v['active'], torrent=blocks.copy(),
                                 last_activity=1794470400, sampled=1794470400) for v in clients}
        if message['action'] == 'add':
            key_id = str(uuid.uuid4())
            credentials = dict(uuid=key_id, private_key=secrets.token_urlsafe(32), public_key=secrets.token_urlsafe(32),
                               short_id=secrets.token_hex(8), path='/api/v2/session/' + secrets.token_hex(16))
            clients.append(dict(id=key_id, name=message['name'], active=True, limit_mbps=100,
                                created='2026-11-11', link=client_url(DEFAULTS, credentials, message['name'])))
        elif message['action'] == 'limit':
            next(v for v in clients if v['id'] == message['id'])['limit_mbps'] = message['limit_mbps']
        elif message['action'] == 'deactivate':
            next(v for v in clients if v['id'] == message['id'])['active'] = False
        elif message['action'] == 'delete':
            clients[:] = [v for v in clients if v['id'] != message['id']]
        elif message['action'] == 'change_password':
            if not hmac.compare_digest(password_hash(message['current_password'], auth['salt']), auth['password_hash']):
                return {'ok': False}
            auth.update(password_hash=password_hash(message['new_password'], auth['salt']), version=secrets.token_hex(32))
        return {'ok': True}
    app = create_app(auth, transport)
    policies, origins, results = {'legacy': False}, [], []

    @app.after_request
    def observe(response):
        from flask import request
        if request.method == 'POST':
            origins.append(request.headers.get('Origin'))
            results.append(response.status_code)
        return response

    # Wrap the WSGI response so the legacy policy overrides production headers.
    actual = app.wsgi_app
    def wrapped(environ, start_response):
        def headers(status, values, exc_info=None):
            if policies['legacy']:
                values = [(k, 'no-referrer' if k.lower() == 'referrer-policy' else v) for k, v in values]
            # Simulate the front proxy losing the completed mutation response.
            if environ.get('PATH_INFO', '').endswith('/add'):
                status = '502 Bad Gateway'
            return start_response(status, values, exc_info)
        return actual(environ, headers)
    app.wsgi_app = wrapped

    with tempfile.TemporaryDirectory() as tmp:
        cert, key = Path(tmp) / 'cert.pem', Path(tmp) / 'key.pem'
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', str(key),
                        '-out', str(cert), '-days', '1', '-subj', '/CN=127.0.0.1'], check=True, capture_output=True)
        server = make_server('127.0.0.1', port, app, ssl_context=(str(cert), str(key)), request_handler=QuietHandler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with sync_playwright() as playwright:
                browser = playwright.chromium.launch(headless=True)
                try:
                    for legacy in (True, False):
                        policies['legacy'] = legacy
                        context = browser.new_context(ignore_https_errors=True)
                        page = context.new_page()
                        page.goto(f'https://127.0.0.1:{port}{prefix}/login')
                        page.get_by_label('Логин').fill('browser-test')
                        page.get_by_label('Пароль').fill(password)
                        with page.expect_navigation():
                            page.get_by_role('button', name='Войти', exact=True).click()
                        if legacy:
                            assert origins[-1] == 'null' and results[-1] == 403
                            assert page.get_by_role('heading', name='Не удалось подтвердить источник запроса').is_visible()
                        else:
                            assert origins[-1] == f'https://127.0.0.1:{port}' and results[-1] == 303
                            assert page.get_by_role('heading', name='Ключи подключения').is_visible()
                            navigations = []
                            page.on('framenavigated', lambda frame: navigations.append(frame.url) if frame == page.main_frame else None)
                            original_url = page.url
                            page.get_by_label('Название устройства').fill('Browser device')
                            page.get_by_role('button', name='Создать ключ', exact=True).click()
                            expect(page.get_by_role('heading', name='Browser device', exact=True)).to_be_visible()
                            expect(page.get_by_role('button', name='Создать ключ', exact=True)).to_be_enabled()
                            assert results[-1] == 200
                            assert 'создан' in page.locator('#operation-status').inner_text()
                            expect(page.locator('#client-count')).to_have_text('1 активных · 1 всего')
                            preview = page.locator('img.qr-preview')
                            toggle = page.locator('.key-toggle')
                            expect(toggle).to_have_attribute('aria-expanded', 'false')
                            expect(preview).to_be_hidden()
                            expect(page.locator('.key-body')).to_be_hidden()
                            for selector in ('.badge', '[data-stat="online"]', '[data-block-total]', '[data-stat="total"]',
                                             '.key-controls .danger:first-of-type'):
                                expect(page.locator(selector).first).to_be_visible()
                            expect(page.locator('.key-controls button:visible')).to_have_count(2)
                            expect(page.locator('[data-block-total]')).to_have_text('0', timeout=15000)
                            toggle.press('Enter')
                            expect(preview).to_be_visible()
                            assert scan_preview(preview) == clients[0]['link']
                            download = page.get_by_role('link', name='Скачать QR')
                            assert download.is_visible()
                            assert len(clients) == 1
                            expect(page.locator('[data-stat="online"]')).to_have_text('Есть соединения', timeout=15000)
                            expect(page.locator('[data-stat="total"]')).to_have_text('3.00 МиБ')
                            expect(page.locator('[data-block-last]')).to_have_text('нет')
                            blocks.update(total=27, day=4, last=1794470400)
                            traffic[0] = 2097152
                            expect(page.locator('[data-stat="total"]')).to_have_text('4.00 МиБ', timeout=15000)
                            expect(page.locator('[data-block-total]')).to_have_text('27')
                            expect(page.locator('[data-block-day]')).to_have_text('4')
                            expect(page.locator('[data-block-last]')).to_contain_text('2026')
                            field = page.get_by_role('spinbutton', name='Мбит/с')
                            expect(field).to_have_value('100')
                            expect(page.get_by_label('Ограничение скорости')).to_be_checked()
                            for limit in (250, 0):
                                page.get_by_label('Ограничение скорости').set_checked(bool(limit))
                                if limit:
                                    field.fill(str(limit))
                                page.once('dialog', lambda dialog: dialog.accept())
                                page.get_by_role('button', name='Применить', exact=True).click()
                                expect(page.locator('#operation-status')).to_contain_text('сохранено' if limit else 'снято')
                                expect(field).to_have_value(str(limit) if limit else '')
                                assert clients[0]['limit_mbps'] == limit
                            expect(field).to_be_disabled()
                            page.locator('[data-stat="total"]').click()
                            expect(page.locator('.key-body')).to_be_hidden()
                            page.once('dialog', lambda dialog: dialog.accept())
                            page.get_by_role('button', name='Деактивировать', exact=True).click()
                            expect(page.locator('.badge')).to_have_text('Отключён')
                            expect(page.locator('img.qr-preview')).to_have_count(0)
                            expect(page.locator('#client-count')).to_have_text('0 активных · 1 всего')
                            expect(page.get_by_role('button', name='Удалить', exact=True)).to_be_enabled()
                            page.once('dialog', lambda dialog: dialog.accept())
                            page.get_by_role('button', name='Удалить', exact=True).click()
                            expect(page.get_by_role('heading', name='Ключей пока нет')).to_be_visible()
                            expect(page.locator('#client-count')).to_have_text('0 активных · 0 всего')
                            expect(page.get_by_role('button', name='Создать ключ', exact=True)).to_be_enabled()
                            assert page.url == original_url and navigations == []
                            # Event delegation must also work after replacing the list.
                            page.get_by_label('Название устройства').fill('Second device')
                            page.get_by_role('button', name='Создать ключ', exact=True).click()
                            expect(page.get_by_role('heading', name='Second device', exact=True)).to_be_visible()
                            expect(page.get_by_role('button', name='Выйти', exact=True)).to_be_enabled()
                            # Separate settings sections; network updates in place.
                            page.get_by_role('link', name='Сеть', exact=True).click()
                            expect(page.locator('#current-outbound')).to_have_text('8.8.8.8')
                            expect(page.locator('#torrent-overview [data-block-total]')).to_have_text('27')
                            expect(page.locator('[data-block-keys]')).to_have_text('1')
                            expect(page.locator('.block-table tbody tr')).to_contain_text('Second device')
                            blocks.update(total=29, day=6)
                            expect(page.locator('[data-block-day]')).to_have_text('6', timeout=15000)
                            policy = page.get_by_role('switch', name='Блокировать торрент-трафик')
                            expect(policy).to_have_attribute('aria-checked', 'false')
                            page.get_by_label('Новый исходящий IPv4').fill('8.8.4.4')
                            main_port = page.get_by_label('Основной TCP-порт')
                            spare_port = page.get_by_label('Номер резервного порта')
                            expect(main_port).to_have_value('443')
                            expect(spare_port).to_be_disabled()
                            page.get_by_role('checkbox', name='Резервный TCP-порт').check()
                            main_port.fill('48000')
                            spare_port.fill('48000')
                            apply_ports = page.get_by_role('button', name='Проверить и применить')
                            apply_ports.click()
                            expect(page.locator('#operation-status')).to_contain_text('разные целые номера портов')
                            spare_port.fill('62443')
                            def check_port(route):
                                assert route.request.method == 'HEAD'
                                assert 'cookie' not in route.request.all_headers()
                                route.fulfill(status=200, body='')
                            page.route('https://127.0.0.1:48000/', check_port)
                            page.route('https://127.0.0.1:62443/', lambda route: route.abort())
                            page.once('dialog', lambda dialog: dialog.accept())
                            apply_ports.click()
                            expect(page.locator('.port-state')).to_contain_text('48000')
                            expect(page.locator('.port-probes')).to_contain_text('доступен из этого браузера')
                            expect(page.locator('.port-probes .problem')).to_contain_text('62443')
                            expect(page.get_by_label('Новый исходящий IPv4')).to_have_value('8.8.4.4')
                            warning = 'Фильтр не гарантирует блокировку всего торрент-трафика.'
                            prompts = []
                            def cancel_policy(dialog):
                                prompts.append(dialog.message)
                                dialog.dismiss()
                            page.once('dialog', cancel_policy)
                            policy.click()
                            assert warning in prompts[0]
                            expect(policy).to_have_attribute('aria-checked', 'false')
                            assert not preferences['block_torrents']
                            page.once('dialog', lambda dialog: dialog.accept())
                            policy.click()
                            expect(policy).to_have_attribute('aria-checked', 'true')
                            expect(page.locator('#torrent-description')).to_contain_text(warning)
                            expect(page.get_by_label('Новый исходящий IPv4')).to_have_value('8.8.4.4')
                            page.once('dialog', lambda dialog: dialog.accept())
                            page.get_by_role('button', name='Сменить IP', exact=True).click()
                            expect(page.locator('#current-outbound')).to_have_text('8.8.4.4')
                            expect(page.locator('#operation-status')).to_contain_text('сохранены')
                            page.get_by_role('link', name='Сайт-заглушка', exact=True).click()
                            page.get_by_label('HTML-код').fill('<h1>Browser cover</h1><script>window.coverExecuted=true</script>')
                            page.get_by_role('button', name='Сохранить страницу', exact=True).click()
                            expect(page.get_by_label('HTML-код')).to_have_value(preferences['html'])
                            assert '<h1>Browser cover</h1>' in preferences['html']
                            assert page.evaluate('window.coverExecuted') is None
                            page.get_by_label('HTML-код').fill('unsaved draft')
                            page.get_by_role('switch', name='Новогодняя тема').click()
                            expect(page.locator('body')).to_have_class('newyear')
                            expect(page.get_by_label('HTML-код')).to_have_value('unsaved draft')
                            page.set_viewport_size(dict(width=390, height=844))
                            assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
                            page.get_by_role('link', name='Ключи', exact=True).click()
                            expect(page.get_by_role('heading', name='Second device', exact=True)).to_be_visible()
                            expect(page.get_by_role('switch', name='Новогодняя тема')).to_have_attribute('aria-checked', 'true')
                            assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
                            page.get_by_role('switch', name='Новогодняя тема').click()
                            expect(page.get_by_role('switch', name='Новогодняя тема')).to_have_attribute('aria-checked', 'false')
                            expect(page.locator('.key-body')).to_be_hidden()
                            toggle.click()
                            page.locator('.backup-profile summary').click()
                            expect(page.get_by_label('Резервная ссылка для HAPP')).to_have_value(clients[0]['backup_link'])
                            alt = page.locator('.backup-profile img')
                            expect(alt).to_be_visible()
                            qr = scan_preview(alt)
                            assert qr == clients[0]['backup_link']
                            assert ':62443?' in qr and ':48000?' in clients[0]['link']
                            assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
                            exemption = page.get_by_role('switch', name='Разрешить торренты для этого ключа')
                            expect(exemption).to_have_attribute('aria-checked', 'false')
                            page.once('dialog', lambda dialog: dialog.dismiss())
                            exemption.click()
                            expect(exemption).to_have_attribute('aria-checked', 'false')
                            for value in ('true', 'false'):
                                page.once('dialog', lambda dialog: dialog.accept())
                                exemption.click()
                                expect(exemption).to_have_attribute('aria-checked', value)
                                assert clients[0]['allow_torrents'] == (value == 'true')
                                expect(alt).to_be_visible()
                            page.get_by_role('link', name='Сменить пароль', exact=True).click()
                            page.get_by_label('Текущий пароль', exact=True).fill('wrong-password')
                            new_password = secrets.token_urlsafe(32)
                            page.get_by_label('Новый пароль', exact=True).fill(new_password)
                            page.get_by_label('Повтор нового пароля', exact=True).fill(new_password)
                            with page.expect_navigation():
                                page.get_by_role('button', name='Сохранить пароль', exact=True).click()
                            assert page.get_by_role('alert').inner_text() == 'Неверный текущий пароль.'
                            page.get_by_label('Текущий пароль', exact=True).fill(password)
                            page.get_by_label('Новый пароль', exact=True).fill(new_password)
                            page.get_by_label('Повтор нового пароля', exact=True).fill(new_password)
                            with page.expect_navigation():
                                page.get_by_role('button', name='Сохранить пароль', exact=True).click()
                            expect(page.get_by_role('heading', name='Управление VPN')).to_be_visible()
                            page.get_by_label('Логин').fill('browser-test')
                            page.get_by_label('Пароль', exact=True).fill(new_password)
                            with page.expect_navigation():
                                page.get_by_role('button', name='Войти', exact=True).click()
                            expect(page.get_by_role('heading', name='Ключи подключения')).to_be_visible()
                            with page.expect_navigation():
                                page.get_by_role('button', name='Выйти', exact=True).click()
                            assert page.get_by_role('heading', name='Управление VPN').is_visible()
                        context.close()
                finally:
                    browser.close()
        finally:
            server.shutdown()
            server.server_close()
    print('PASS: native login, lost mutation response, live CRUD and statistics without navigation, scan rendered QR thumbnail, logout.')


if __name__ == '__main__':
    main()
