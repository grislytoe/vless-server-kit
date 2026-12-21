#!/usr/bin/env python3
"""Unprivileged admin UI, published only through the local Nginx TLS fallback."""
from collections import OrderedDict
from datetime import timedelta
from functools import wraps
import hmac
import io
import ipaddress
import json
from pathlib import Path
import secrets
import socket
import threading
import uuid

from flask import Flask, abort, flash, g, jsonify, redirect, render_template, request, send_file, session, url_for
from werkzeug.middleware.proxy_fix import ProxyFix
from config import validate_ports
from panel_setup import verify_password
from security_state import SecurityState


def rpc(message):
    with socket.socket(socket.AF_UNIX) as conn:
        conn.settimeout(65)
        conn.connect('/run/vless-admin/control.sock')
        conn.sendall(json.dumps(message).encode() + b'\n')
        raw = conn.makefile('rb').readline(3_000_001)
    if len(raw) > 3_000_000:
        raise RuntimeError('Response too large.')
    result = json.loads(raw)
    if 'error' in result:
        raise RuntimeError(result['error'])
    return result['result']


def create_app(auth=None, transport=rpc):
    supplied_auth = auth
    auth = auth or json.loads(Path('/etc/vless-panel/admin.json').read_text())
    app = Flask(__name__, static_url_path=auth['panel_path'] + '/static')
    # Gunicorn accepts only the local Nginx Unix socket. Trust its fixed HTTPS
    # scheme header, keeping host/address headers outside this trust boundary.
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=0, x_proto=1, x_host=0, x_port=0, x_prefix=0)
    prefix = auth['panel_path']
    app.config.update(SECRET_KEY=auth['secret'], SESSION_COOKIE_NAME='vless_admin',
        SESSION_COOKIE_PATH=prefix + '/', SESSION_COOKIE_SECURE=True, SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE='Strict', PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
        SESSION_REFRESH_EACH_REQUEST=False, MAX_CONTENT_LENGTH=819200, MAX_FORM_MEMORY_SIZE=819200, MAX_FORM_PARTS=10)
    state = SecurityState(':memory:' if supplied_auth is not None else '/var/lib/vless-panel/security.sqlite3')
    app.extensions['security_state'] = state
    operations, operation_lock = OrderedDict(), threading.Lock()

    def operation_result(identifier):
        with operation_lock:
            value = operations.get(identifier)
            if value is None or value['owner'] != session['csrf']:
                return None
            if value.get('network') and value['status'] == 'pending':
                try:
                    result = transport(dict(action='outbound_status', id=identifier))
                    value.update(status=result['status'], message=result['message'])
                except (OSError, RuntimeError):
                    pass
            return dict(status=value['status'], message=value['message'])


    @app.before_request
    def security():
        if not request.is_secure:
            abort(400)
        if request.host != auth['domain']:
            abort(400)
        # Asset requests must not mint a competing session/CSRF cookie.
        if request.endpoint == 'static':
            return
        try:
            g.admin_auth = supplied_auth if supplied_auth is not None else json.loads(Path('/etc/vless-panel/admin.json').read_text())
        except (OSError, ValueError):
            abort(503)
        if session.get('authenticated') and (session.get('auth_version', '') != g.admin_auth.get('version', '') or
                                             not state.valid(session.get('sid'))):
            state.revoke(session.get('sid'))
            session.clear()
        if 'csrf' not in session:
            session['csrf'] = secrets.token_urlsafe(32)
        if request.method == 'POST':
            if request.endpoint != 'cover_page' and (request.content_length or 0) > 8192:
                abort(413)
            if request.headers.get('Origin') not in (None, 'https://' + auth['domain']):
                app.logger.warning('Form rejected: unexpected Origin header')
                return render_template('request_origin.html'), 403
            if not hmac.compare_digest(session['csrf'].encode(), request.form.get('csrf', '').encode()):
                app.logger.warning('Form rejected: missing or expired CSRF session')
                if request.endpoint == 'login':
                    return render_template('login.html', error=(
                        'Сессия формы устарела или браузер не передал cookie. '
                        'Повторите вход в этой форме. Разрешите cookie для домена панели.')), 403
                return render_template('form_expired.html'), 403

    @app.after_request
    def headers(response):
        response.headers['Cache-Control'] = 'no-store'
        response.headers['Pragma'] = 'no-cache'
        response.headers['X-Content-Type-Options'] = 'nosniff'
        # no-referrer makes native form POSTs send Origin: null in browsers,
        # contradicting our same-origin check. Keep referrers internal only.
        response.headers['Referrer-Policy'] = 'same-origin'
        response.headers['X-Frame-Options'] = 'DENY'
        response.headers['Content-Security-Policy'] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; "
            "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
        if request.endpoint == 'network_page' and session.get('authenticated'):
            # The operator can change ports without reloading this page.
            host = auth['domain'].split(':')[0]
            response.headers['Content-Security-Policy'] += f"; connect-src 'self' https://{host}:*"
        return response

    def login_required(function):
        @wraps(function)
        def wrapped(*args, **kwargs):
            if not session.get('authenticated'):
                return redirect(url_for('login'))
            return function(*args, **kwargs)
        return wrapped

    @app.context_processor
    def appearance_context():
        return dict(panel_newyear=session.get('newyear', False))

    def sync_appearance():
        try:
            value = transport(dict(action='appearance_get')).get('newyear', False)
            if session.get('newyear') != value:
                session['newyear'] = value
        except (OSError, RuntimeError):
            pass

    @app.route(prefix + '/login', methods=['GET', 'POST'])
    def login():
        error = None
        if request.method == 'POST':
            if state.blocked('login', request.headers.get('X-Real-IP', request.remote_addr)):
                return render_template('login.html', error='Слишком много попыток. Повторите через 15 минут.'), 429
            password = request.form.get('password', '')
            if len(password) > 256:
                abort(400)
            current_auth = g.admin_auth
            valid_password = verify_password(password, current_auth)
            if valid_password and hmac.compare_digest(request.form.get('username', '').encode(), current_auth['username'].encode()):
                state.revoke(session.get('sid'))
                session.clear()
                session.update(authenticated=True, csrf=secrets.token_urlsafe(32), auth_version=current_auth.get('version', ''), sid=state.new_session())
                session.permanent = True
                return redirect(url_for('index'), code=303)
            error = 'Неверный логин или пароль.'
        return render_template('login.html', error=error)

    @app.route(prefix + '/password', methods=['GET', 'POST'])
    @login_required
    def change_password():
        error = None
        if request.method == 'POST':
            if state.blocked('password', request.headers.get('X-Real-IP', request.remote_addr)):
                return render_template('password.html', error='Слишком много попыток. Повторите через 15 минут.'), 429
            current = request.form.get('current_password', '')
            new = request.form.get('new_password', '')
            if not 16 <= len(new) <= 256:
                error = 'Новый пароль должен содержать 16–256 символов.'
            elif new != request.form.get('confirmation', ''):
                error = 'Новые пароли не совпадают.'
            elif len(current) > 256:
                error = 'Неверный текущий пароль.'
            else:
                try:
                    result = transport(dict(action='change_password', current_password=current, new_password=new))
                    if result.get('ok'):
                        state.revoke(session.get('sid'))
                        session.clear()
                        flash('Пароль изменён. Войдите с новым паролем.')
                        return redirect(url_for('login'), code=303)
                    error = 'Неверный текущий пароль.'
                except (OSError, RuntimeError):
                    error = 'Не удалось сменить пароль. Повторите позже.'
        return render_template('password.html', error=error), 400 if error else 200

    @app.post(prefix + '/logout')
    def logout():
        state.revoke(session.get('sid'))
        session.clear()
        return redirect(url_for('login'), code=303)

    @app.get(prefix + '/')
    @login_required
    def index():
        sync_appearance()
        try:
            clients = transport(dict(action='list'))
        except (OSError, RuntimeError):
            return render_template('error.html'), 503
        result = operation_result(request.args.get('operation', ''))
        return render_template('index.html', clients=clients, domain=auth['domain'], operation=result)

    @app.get(prefix + '/operation/<uuid:identifier>')
    @login_required
    def operation_status(identifier):
        result = operation_result(str(identifier))
        if result is None:
            abort(404)
        return jsonify(result)

    @app.get(prefix + '/statistics')
    @login_required
    def statistics():
        try:
            return jsonify(transport(dict(action='statistics')))
        except (OSError, RuntimeError):
            return jsonify(error='Statistics unavailable'), 503

    def torrent_toggle(action, **fields):
        flags = request.form.getlist('enabled')
        if flags not in (['on'], ['off']):
            abort(400)
        return mutate(dict(action=action, enabled=flags[0] == 'on', **fields))

    @app.post(prefix + '/network/ports')
    @login_required
    def vpn_ports():
        def number(field):
            values = request.form.getlist(field)
            if (len(values) != 1 or not 1 <= len(values[0]) <= 5 or
                    not values[0].isascii() or not values[0].isdigit() or int(values[0]) == 0):
                abort(400)
            return int(values[0])
        flags = request.form.getlist('backup_enabled')
        if flags not in ([], ['on']) or (not flags and 'backup_port' in request.form):
            abort(400)
        primary, backup = number('port'), number('backup_port') if flags else 0
        try:
            validate_ports(primary, backup)
        except ValueError:
            abort(400)
        return mutate(dict(action='vpn_ports', port=primary, backup_port=backup))

    @app.post(prefix + '/network/torrents')
    @login_required
    def torrent_policy():
        return torrent_toggle('torrent_policy')

    @app.route(prefix + '/network', methods=['GET', 'POST'])
    @login_required
    def network_page():
        if request.method == 'POST':
            try:
                outbound = str(ipaddress.IPv4Address(request.form.get('outbound', '').strip()))
                if not ipaddress.IPv4Address(outbound).is_global:
                    raise ValueError()
            except ValueError:
                abort(400)
            # A durable operation ID is mandatory for destructive network work.
            if not request.form.get('operation_id'):
                abort(400)
            return mutate(dict(action='outbound_start', outbound=outbound))
        sync_appearance()
        try:
            info = transport(dict(action='outbound_info'))
        except (OSError, RuntimeError):
            return render_template('error.html'), 503
        return render_template('network.html', info=info, operation=operation_result(request.args.get('operation', '')))

    @app.get(prefix + '/network-status/<uuid:identifier>')
    @login_required
    def network_status(identifier):
        try:
            return jsonify(transport(dict(action='outbound_status', id=str(identifier))))
        except (OSError, RuntimeError):
            return jsonify(error='Operation unavailable'), 503

    @app.route(prefix + '/cover', methods=['GET', 'POST'])
    @login_required
    def cover_page():
        sync_appearance()
        error = None
        if request.method == 'POST':
            html = request.form.get('html', '')
            if not html.strip() or len(html.encode('utf-8')) > 262144 or any(ord(c) < 32 and c not in '\r\n\t' for c in html):
                error = 'Введите HTML размером до 256 КиБ без управляющих символов.'
            else:
                try:
                    transport(dict(action='cover_save', html=html))
                    flash('Сайт-заглушка сохранён. VPN и ключи не изменены.')
                    return redirect(url_for('cover_page'), code=303)
                except (OSError, RuntimeError):
                    error = 'Не удалось сохранить страницу. Прежний файл сохранён при ошибке записи.'
        else:
            try:
                html = transport(dict(action='cover_get'))['html']
            except (OSError, RuntimeError, KeyError):
                return render_template('error.html'), 503
        return render_template('cover.html', html=html, error=error, domain=auth['domain']), 400 if error else 200

    @app.route(prefix + '/appearance', methods=['GET', 'POST'])
    @login_required
    def appearance_page():
        if request.method == 'POST':
            try:
                result = transport(dict(action='appearance_save', newyear=request.form.get('newyear') == 'on'))
                session['newyear'] = result['newyear']
            except (OSError, RuntimeError):
                return render_template('error.html'), 503
            if request.headers.get('Accept') == 'application/json':
                return jsonify(newyear=session['newyear'])
        return redirect(url_for('index'), code=303)

    @app.post(prefix + '/add')
    @login_required
    def add():
        name = request.form.get('name', '').strip()
        if not 1 <= len(name) <= 80 or any(ord(v) < 32 for v in name):
            abort(400)
        return mutate(dict(action='add', name=name))

    def mutate(message):
        identifier = request.form.get('operation_id')
        if identifier:
            try:
                identifier = str(uuid.UUID(identifier))
            except ValueError:
                abort(400)
            with operation_lock:
                if identifier in operations:
                    abort(409)
                if len(operations) >= 256:
                    completed = next((k for k, v in operations.items() if v['status'] != 'pending'), None)
                    if completed is None:
                        abort(503)
                    operations.pop(completed)
                operations[identifier] = dict(owner=session['csrf'], status='pending', message='Применяем изменения…')
                if message['action'] == 'outbound_start':
                    operations[identifier]['network'] = True
                    message['id'] = identifier
        try:
            result = transport(message)
            status = 'pending' if message['action'] == 'outbound_start' else 'success'
            if message['action'] == 'vpn_ports':
                if not result.get('ok'):
                    status = 'error'
                    notice = f"Порт {result['port']} занят или недоступен на сервере. Настройки не изменены."
                else:
                    notice = 'Порты проверены на сервере. Обновите в HAPP профили, для которых изменился порт.'
            elif message['action'] == 'add':
                notice = f'Ключ «{message["name"]}» создан. Ссылка и QR доступны в списке ниже.'
            elif message['action'] == 'torrent_policy':
                notice = 'Блокировка торрентов включена.' if message['enabled'] else 'Блокировка торрентов выключена.'
            elif message['action'] == 'torrent_exception':
                notice = 'Исключение для ключа добавлено.' if message['enabled'] else 'Исключение для ключа снято.'
            elif message['action'] == 'limit':
                rate = message['limit_mbps']
                notice = f'Ограничение сохранено. До {rate} Мбит/с в каждом направлении.' if rate else 'Ограничение снято.'
            elif message['action'] == 'outbound_start':
                notice = 'Проверяем новый адрес. VPN может кратко переподключиться…'
            else:
                notice = 'Изменения применены. VPN-соединения могут переподключиться.'
        except (OSError, RuntimeError):
            notice = ('Не удалось подтвердить изменение порта. Проверьте действующий порт и журнал vless-admin.'
                      if message['action'] == 'vpn_ports' else
                      'Не удалось подтвердить применение. Проверьте список ключей и журнал vless-admin перед повтором.')
            status = 'error'
        if identifier:
            with operation_lock:
                operations[identifier].update(status=status, message=notice)
            return jsonify(status=status)
        flash(notice)
        return redirect(url_for('network_page' if message['action'] in ('torrent_policy', 'vpn_ports') else 'index'), code=303)

    @app.post(prefix + '/key/<uuid:key_id>/<action>')
    @login_required
    def update(key_id, action):
        if action == 'torrents':
            return torrent_toggle('torrent_exception', id=str(key_id))
        if action == 'limit':
            enabled = request.form.get('enabled')
            raw = request.form.get('limit_mbps', '')
            if enabled == 'on':
                if not (1 <= len(raw) <= 5 and raw.isascii() and raw.isdigit() and 1 <= int(raw) <= 10000):
                    abort(400)
            elif enabled is not None or raw:
                abort(400)
            return mutate(dict(action='limit', id=str(key_id), limit_mbps=int(raw) if enabled else 0))
        if action not in ('deactivate', 'delete'):
            abort(404)
        return mutate(dict(action=action, id=str(key_id)))

    @app.get(prefix + '/key/<uuid:key_id>/qr.png')
    @login_required
    def qr(key_id):
        import qrcode
        try:
            clients = transport(dict(action='list'))
        except (OSError, RuntimeError):
            abort(503)
        client = next((v for v in clients if v['id'] == str(key_id) and v['active']), None)
        if client is None:
            abort(404)
        output = io.BytesIO()
        preview = request.args.get('preview') == '1'
        profile = request.args.get('profile', 'primary')
        if profile not in ('primary', 'backup') or (profile == 'backup' and not client.get('backup_link')):
            abort(404)
        # The expandable backup panel has room for a larger, integer-scale preview.
        box = 3 if profile == 'backup' else 2
        code = qrcode.QRCode(box_size=box if preview else 8, border=4,
                             error_correction=qrcode.constants.ERROR_CORRECT_M)
        code.add_data(client['backup_link'] if profile == 'backup' else client['link'])
        code.make(fit=True)
        code.make_image(fill_color='black', back_color='white').save(output, format='PNG')
        output.seek(0)
        return send_file(output, mimetype='image/png', as_attachment=not preview,
                         download_name=f'happ-{key_id}{"-backup" if profile == "backup" else ""}.png', max_age=0)

    return app
