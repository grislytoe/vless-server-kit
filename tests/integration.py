"""Real local Xray -> XHTTP/REALITY -> Xray -> HTTP download/upload test.

Uses a real Nginx fallback. No VPS or public listener; throw-away test credentials.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from statistics import median
import asyncio
import os
from contextlib import ExitStack
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from config import DEFAULTS, client_config, nginx_config, server_config, write
from probe import available_port, wait_port, udp_probe, recv_exact, fetch_archive
from traffic_stats import TrafficStore, query_snapshot
from torrent_events import BlockEvents, Notification
from admin import Manager
from network_transaction import OutboundTransaction
from config import client_url
from limiter import listen


PAYLOAD = bytes(range(256)) * 16384  # 4 MiB, exact digest checked in both directions.
SOURCES = []


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        SOURCES.append(self.client_address[0])
        self.send_response(200)
        if self.path.endswith('?ping'):
            self.send_header('Content-Length', '0')
            self.end_headers()
            return
        repeats = 4 if self.path.endswith('?bench') else 1
        self.send_header("Content-Length", str(len(PAYLOAD) * repeats))
        self.end_headers()
        if self.path == '/cut':
            self.wfile.write(PAYLOAD[:16384])
            self.close_connection = True
            return
        for _ in range(repeats):
            self.wfile.write(PAYLOAD)

    def do_POST(self):
        SOURCES.append(self.client_address[0])
        value = self.rfile.read(int(self.headers["Content-Length"]))
        data = hashlib.sha256(value).hexdigest().encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass

    def handle(self):
        try:
            super().handle()
        except ConnectionResetError:
            # Expected when revocation deliberately closes existing Xray streams.
            pass


# Synthetic protocol handshakes sent only to loopback sinks, never to peers.
BT = b'\x13BitTorrent protocol' + bytes(8) + b'i' * 20 + b'p' * 20
UTP = b'\x41\x00\x01\x02' + bytes(16)


class PeerTCP(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(4)
        if recv_exact(self.request, len(BT)) == BT:
            self.server.received += 1
            self.request.sendall(b'ok')


class PeerUDP(socketserver.BaseRequestHandler):
    def handle(self):
        packet, sock = self.request
        if packet == UTP:
            self.server.received += 1
            sock.sendto(b'ok', self.client_address)


def peer_test(proxy, sink, udp, allowed):
    before = sink.received
    address = b'\x01\x7f\x00\x00\x01' + sink.server_address[1].to_bytes(2, 'big')
    with socket.create_connection(('127.0.0.1', proxy), timeout=5) as control:
        control.sendall(b'\x05\x01\x00')
        assert recv_exact(control, 2) == b'\x05\x00'
        control.sendall(b'\x05\x03\x00\x01' + bytes(6) if udp else b'\x05\x01\x00' + address)
        reply = recv_exact(control, 10)
        assert reply[:4] == b'\x05\x00\x00\x01'
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as packet:
            if udp:
                packet.sendto(bytes(3) + address + UTP, ('127.0.0.1', int.from_bytes(reply[-2:], 'big')))
            else:
                control.sendall(BT)
            channel = packet if udp else control
            channel.settimeout(5 if allowed else 1.2)
            try:
                response = channel.recv(128)
            except (socket.timeout, ConnectionResetError):
                response = b''
            assert response.endswith(b'ok') == allowed, (udp, allowed, 'unexpected peer response')
            assert sink.received == before + int(allowed), (udp, allowed, 'unexpected peer delivery')


class DNSHandler(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        # A deterministic local DNS answer, passed only through the real tunnel.
        response = data[:2] + b'\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00' + data[12:]
        response += b'\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xc0\x00\x02\x01'
        sock.sendto(response, self.client_address)


def stop(process):
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def start(stack, args, log):
    process = subprocess.Popen(args, stdout=log, stderr=log)
    stack.callback(stop, process)
    return process


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--xray", required=True)
    p.add_argument("--nginx", required=True)
    p.add_argument("--client-core", help="Optional compatible client executable, e.g. the core packaged with Happ")
    p.add_argument("--openssl", required=True)
    p.add_argument("--benchmark", action="store_true", help="Local loopback throughput only")
    args = p.parse_args()
    with tempfile.TemporaryDirectory(prefix="vless-integration-", dir=Path(__file__).resolve().parent) as tmp, ExitStack() as stack:
        root = Path(tmp)
        (root / "logs").mkdir()
        (root / "temp").mkdir()
        cert, key = root / "cert.pem", root / "key.pem"
        subprocess.run([args.openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(key), "-out", str(cert), "-days", "1", "-subj", "/CN=lab.example.test"],
            check=True, capture_output=True)
        s = dict(DEFAULTS, domain="lab.example.test", inbound_ip="127.0.0.1", outbound_ip="127.0.0.2",
                 port=available_port(), fallback_port=available_port())
        s['backup_port'] = available_port()
        # Exercise the installer's first-run generators before any key changes.
        fresh = root / 'fresh'
        fresh.mkdir()
        def generate(*args):
            subprocess.run([sys.executable, str(Path(__file__).resolve().parents[1] / 'config.py'),
                *args, '--settings', 'settings.json'], cwd=fresh, check=True, capture_output=True)
        generate('settings', '--domain', s['domain'], '--inbound', s['inbound_ip'], '--outbound', s['outbound_ip'])
        generate('credentials', '--credentials', 'credentials.json', '--xray', str(Path(args.xray).resolve()))
        manager = Manager(fresh)
        manager.initialize()
        generate('render', '--credentials', 'credentials.json', '--output', 'generated')
        settings = json.loads((fresh / 'settings.json').read_text())
        c = json.loads((fresh / 'credentials.json').read_text())
        first = manager._dispatch({'action': 'list'})[0]
        generated = fresh / 'generated'
        assert settings['port'] == 443 and not settings.get('backup_port')
        assert first['link'].split('#')[0] == (generated / 'client.txt').read_text().split('#')[0]
        assert json.loads((generated / 'client.json').read_text()) == client_config(settings, c)
        rendered = json.loads((generated / 'config.json').read_text())
        assert first['limit_mbps'] == 100
        assert rendered['routing']['rules'] == [dict(inboundTag=['vless-xhttp'], user=[c['uuid']], outboundTag='limit-0-100')]
        # A fresh private hop token is generated on each render. Compare everything else.
        expected = server_config(settings, c, [first])
        for cfg in (rendered, expected):
            token = cfg['inbounds'][1]['settings']['clients'][0].pop('id')
            assert token != c['uuid'] and cfg['outbounds'][1]['settings'].pop('id') == token
        assert rendered == expected
        s['fingerprint'] = settings['fingerprint']
        print('PASS: first-run settings, credentials, render and panel agree on the default 443 profile.')
        other = dict(c, uuid=str(uuid.uuid4()))
        nginx = nginx_config(s, tls=True).replace("listen 127.0.0.1:80", f"listen 127.0.0.1:{available_port()}")
        nginx = nginx.replace(f"/etc/letsencrypt/live/{s['domain']}/fullchain.pem", cert.as_posix())
        nginx = nginx.replace(f"/etc/letsencrypt/live/{s['domain']}/privkey.pem", key.as_posix())
        nginx = nginx.replace("/var/www/vless-cover", root.as_posix())
        nginx = nginx.replace('index index.html;', 'index index.html;\nlocation = /whoami { return 200 "$remote_addr"; }')
        (root / "index.html").write_text("local fallback")
        nginx = ("daemon off;\nmaster_process off;\npid logs/nginx.pid;\nerror_log logs/error.log;\n"
                 "events {}\nhttp {\naccess_log logs/access.log;\n"
                 "client_body_temp_path temp/client;\nproxy_temp_path temp/proxy;\n"
                 "fastcgi_temp_path temp/fastcgi;\nuwsgi_temp_path temp/uwsgi;\nscgi_temp_path temp/scgi;\n"
                 + nginx + "\n}\n")
        write(root / "nginx.conf", nginx)
        prefix = root.as_posix() + "/"
        result = subprocess.run([args.nginx, "-t", "-p", prefix, "-c", "nginx.conf"], capture_output=True, text=True)
        if result.returncode:
            raise RuntimeError(result.stdout + result.stderr)
        log = stack.enter_context((root / "process.log").open("w+"))
        try:
            fallback = start(stack, [args.nginx, "-p", prefix, "-c", "nginx.conf"], log)
            wait_port(s["fallback_port"], fallback)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            context.minimum_version = ssl.TLSVersion.TLSv1_3
            context.set_alpn_protocols(["h2"])
            with socket.create_connection(("127.0.0.1", s["fallback_port"])) as raw:
                raw.sendall(b'PROXY TCP4 127.0.0.1 127.0.0.1 12345 443\r\n')
                with context.wrap_socket(raw, server_hostname=s["domain"]) as tls:
                    assert tls.selected_alpn_protocol() == "h2"
                    assert tls.version() == "TLSv1.3"
            try:
                with socket.create_connection(("127.0.0.1", s["fallback_port"])) as raw:
                    raw.sendall(b'PROXY TCP4 127.0.0.1 127.0.0.1 12345 443\r\n')
                    context.wrap_socket(raw, server_hostname="wrong.example.test")
            except ssl.SSLError:
                pass
            else:
                raise AssertionError("Nginx accepted an unauthorized SNI")

            context.set_alpn_protocols(['http/1.1'])
            with socket.create_connection(('127.0.0.1', s['fallback_port'])) as raw:
                raw.sendall(b'PROXY TCP4 198.51.100.44 127.0.0.1 12345 443\r\n')
                with context.wrap_socket(raw, server_hostname=s['domain']) as tls:
                    tls.sendall(f'GET /whoami HTTP/1.1\r\nHost: {s["domain"]}\r\nConnection: close\r\n\r\n'.encode())
                    response = b''
                    while True:
                        part = tls.recv(4096)
                        if not part:
                            break
                        response += part
                    assert response.endswith(b'198.51.100.44'), response
            with socket.create_connection(('127.0.0.1', s['fallback_port'])) as raw:
                raw.sendall(b'PROXY TCP4 198.51.100.44 127.0.0.1 12345 443\r\n')
                with context.wrap_socket(raw, server_hostname=s['domain']) as tls:
                    tls.sendall(f'GET / HTTP/1.1\r\nHost: {s["domain"]}\r\nConnection: close\r\n\r\n'.encode())
                    response = b''
                    while True:
                        part = tls.recv(4096)
                        if not part:
                            break
                        response += part
                    assert b'Content-Security-Policy: sandbox;' in response
                    assert b'charset=utf-8' in response
                    assert b"script-src" not in response  # default-src none blocks scripts
                    assert b"default-src 'none'" in response

            http = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            stack.callback(http.server_close)
            stack.callback(http.shutdown)
            threading.Thread(target=http.serve_forever, daemon=True).start()
            http_port = http.server_address[1]
            https = stack.enter_context(ThreadingHTTPServer(('127.0.0.1', 0), Handler))
            origin_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            origin_tls.load_cert_chain(cert, key)
            https.socket = origin_tls.wrap_socket(https.socket, server_side=True)
            threading.Thread(target=https.serve_forever, daemon=True).start()
            stack.callback(https.shutdown)
            https_port = https.server_address[1]
            dns = socketserver.ThreadingUDPServer(('127.0.0.1', 0), DNSHandler)
            stack.callback(dns.server_close)
            stack.callback(dns.shutdown)
            threading.Thread(target=dns.serve_forever, daemon=True).start()
            dns_port = dns.server_address[1]
            tcp_peer = socketserver.ThreadingTCPServer(('127.0.0.1', 0), PeerTCP)
            udp_peer = socketserver.ThreadingUDPServer(('127.0.0.1', 0), PeerUDP)
            for sink in (tcp_peer, udp_peer):
                sink.received = 0
                stack.callback(sink.server_close)
                stack.callback(sink.shutdown)
                threading.Thread(target=sink.serve_forever, daemon=True).start()
            socks = available_port()
            clients = [dict(id=c['uuid'], name='First', active=True), dict(id=other['uuid'], name='Second', active=True)]
            api_port = available_port()
            server_cfg = server_config(s, c, clients, stats_address=f'127.0.0.1:{api_port}')
            # Test-only: permit this exact loopback target. Production keeps Xray's
            # default private-network protection and has no such override.
            server_cfg["outbounds"][0]["settings"] = {"finalRules": [
                {"action": "allow", "ip": ["127.0.0.1"], "port": http_port},
                {"action": "allow", "ip": ["127.0.0.1"], "port": https_port},
                {"action": "allow", "ip": ["127.0.0.1"], "port": dns_port},
                {"action": "allow", "ip": ["127.0.0.1"], "port": tcp_peer.server_address[1]},
                {"action": "allow", "ip": ["127.0.0.1"], "port": udp_peer.server_address[1]}]}
            write(root / "server.json", server_cfg)
            client_cfg = client_config(s, c, socks_port=socks, address=s["inbound_ip"])
            client_cfg['outbounds'][0]['sendThrough'] = '127.0.0.2'
            write(root / "client.json", client_cfg)
            server = start(stack, [args.xray, "run", "-config", str(root / "server.json")], log)
            wait_port(s["port"], server)
            client = start(stack, [args.xray, "run", "-config", str(root / "client.json")], log)
            wait_port(socks, client)
            curl = ["curl", "--noproxy", "", "--proxy", f"socks5h://127.0.0.1:{socks}",
                    "-fsS", "--connect-timeout", "5", "--max-time", "15"]
            url = f"http://127.0.0.1:{http_port}/data"
            download = subprocess.run(curl + [url], capture_output=True, check=True).stdout
            assert hashlib.sha256(download).digest() == hashlib.sha256(PAYLOAD).digest()
            upload = subprocess.run(curl + ["--data-binary", "@-", url], input=PAYLOAD,
                                    capture_output=True, check=True).stdout
            assert upload.decode() == hashlib.sha256(PAYLOAD).hexdigest()
            backup_socks = available_port()
            backup_cfg = client_config(s, c, socks_port=backup_socks, address=s['inbound_ip'], backup=True)
            write(root / 'backup.json', backup_cfg)
            backup_client = start(stack, [args.client_core or args.xray, 'run', '-config', str(root / 'backup.json')], log)
            wait_port(backup_socks, backup_client)
            backup_curl = [v.replace(str(socks), str(backup_socks)) for v in curl]
            assert subprocess.run(backup_curl + [url], capture_output=True, check=True).stdout == PAYLOAD
            udp_probe(backup_socks, resolvers=('127.0.0.1',), dns_port=dns_port)
            # The HTTPS origin here has a throwaway certificate on loopback.
            secure_url = f'https://127.0.0.1:{https_port}/data'
            for command in (curl, backup_curl):
                assert subprocess.run(command + ['-k', secure_url], check=True, capture_output=True).stdout == PAYLOAD
                uploaded = subprocess.run(command + ['-k', '--data-binary', '@-', secure_url],
                                          input=PAYLOAD, check=True, capture_output=True)
                assert uploaded.stdout == hashlib.sha256(PAYLOAD).hexdigest().encode()
            print('PASS: 4 MiB HTTPS in both directions on both ports, alternate client UDP.')
            for proxy in (socks, backup_socks):
                route = ['--noproxy', '', '--proxy', f'socks5h://127.0.0.1:{proxy}', '-k']
                size, expected = len(PAYLOAD), hashlib.sha256(PAYLOAD).hexdigest()
                assert fetch_archive((secure_url, size, expected), route)[0]
                assert not fetch_archive((secure_url, size, '0' * 64), route)[0]
                short = fetch_archive((secure_url.replace('/data', '/cut'), size, expected), route)
                assert not short[0] and '16384/' in short[1], short
            print('PASS: HTTPS probe rejects a 16 KiB cutoff and wrong digest on both VPN ports.')
            # A second connection exercises reuse/reconnect without touching credentials.
            again = subprocess.run(curl + [f"http://localhost:{http_port}/data"], capture_output=True, check=True).stdout
            assert again == PAYLOAD
            assert SOURCES and set(SOURCES) == {"127.0.0.2"}, SOURCES
            def sample():
                return query_snapshot(args.xray, address=f'127.0.0.1:{api_port}', epoch_reader=lambda: str(server.pid))
            store = TrafficStore(root / 'traffic.sqlite3')
            epoch, values = sample()
            store.collect([c['uuid'], other['uuid']], epoch, values)
            initial = store.read()[c['uuid']]
            assert initial['upload'] >= len(PAYLOAD) and initial['download'] >= 2 * len(PAYLOAD), initial
            assert other['uuid'] not in values, 'Traffic was attributed to an unused key'
            held = start(stack, curl + ['--limit-rate', '64k', '--max-time', '4', url], log)
            for _ in range(10):
                time.sleep(0.1)
                _, online_values = sample()
                if online_values.get(c['uuid'], {}).get('online'):
                    break
            assert online_values[c['uuid']]['online'] > 0
            stop(held)
            udp_probe(socks, resolvers=('127.0.0.1',), dns_port=dns_port)
            private = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
            stack.callback(private.server_close)
            stack.callback(private.shutdown)
            threading.Thread(target=private.serve_forever, daemon=True).start()
            private_port = private.server_address[1]
            # A reachable private service outside the precise test exceptions
            # must stay inaccessible through VLESS, including DNS resolution.
            import urllib.request
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(
                    f'http://127.0.0.1:{private_port}/data', timeout=5) as direct:
                assert direct.read() == PAYLOAD
            for target in ('127.0.0.1', 'localhost'):
                blocked = subprocess.run(curl + ['--max-time', '4',
                    f'http://{target}:{private_port}/data'], capture_output=True)
                assert blocked.returncode != 0, 'Tunnel reached a private service'
            # Add a second real client, then revoke it by replacing/restarting server config.
            other_port = available_port()
            write(root / 'other.json', client_config(s, other, socks_port=other_port, address=s['inbound_ip']))
            other_process = start(stack, [args.xray, 'run', '-config', str(root / 'other.json')], log)
            wait_port(other_port, other_process)
            other_curl = [v.replace(str(socks), str(other_port)) for v in curl]
            assert subprocess.run(other_curl + [url], capture_output=True, check=True).stdout == PAYLOAD
            epoch, values = sample()
            store.collect([c['uuid'], other['uuid']], epoch, values)
            def benchmark(label, command):
                # Median of three warm runs, 16 MiB per transfer. Exclude curl
                # startup and stdout handling from the single-stream measurement.
                def fetch():
                    timing = subprocess.run(command + ['-o', os.devnull, '-w', '%{time_total} %{size_download}',
                        url + '?bench'], capture_output=True, check=True, text=True).stdout.split()
                    assert int(timing[1]) == len(PAYLOAD) * 4
                    return float(timing[0])
                fetch()
                latency = median(float(subprocess.run(command + ['-o', os.devnull, '-w', '%{time_starttransfer}',
                    url + '?ping'], capture_output=True, check=True, text=True).stdout) * 1000 for _ in range(9))
                size = len(PAYLOAD) * 4 * 8 / 1e6
                single = median(size / fetch() for _ in range(3))
                parallel = []
                with ThreadPoolExecutor(max_workers=4) as pool:
                    for _ in range(3):
                        start_time = time.monotonic()
                        list(pool.map(lambda _: fetch(), range(4)))
                        parallel.append(4 * size / (time.monotonic() - start_time))
                print(f'Loopback {label}: TTFB {latency:.2f} ms, 1 stream {single:.1f}, 4 combined {median(parallel):.1f} Mbps')
            if args.benchmark:
                benchmark('direct HTTP', ['curl', '--noproxy', '*', '-fsS', '--max-time', '15'])
                benchmark('stock XHTTP', other_curl)
            for sink in (tcp_peer, udp_peer):
                peer_test(socks, sink, sink is udp_peer, True)
            # Same unthrottled users, same destination, filtering enabled.
            stop(server)
            filtered = server_config(dict(s, block_torrents=True), c, clients,
                                     stats_address=f'127.0.0.1:{api_port}')
            filtered['outbounds'][0] = server_cfg['outbounds'][0]
            # Portable loopback transport for tests. The installer smoke test
            # exercises Xray's real Unix socket with systemd credentials.
            events = BlockEvents()
            receiver = stack.enter_context(socketserver.TCPServer(('127.0.0.1', 0), Notification))
            receiver.events = events
            stack.callback(receiver.shutdown)
            threading.Thread(target=receiver.serve_forever, daemon=True).start()
            hook = f'http://127.0.0.1:{receiver.server_address[1]}/'
            filtered['routing']['rules'][0]['webhook']['url'] = hook
            write(root / 'server.json', filtered)
            server = start(stack, [args.xray, 'run', '-config', str(root / 'server.json')], log)
            wait_port(s['port'], server)
            assert subprocess.run(other_curl + [url], capture_output=True, check=True).stdout == PAYLOAD
            for sink in (tcp_peer, udp_peer):
                peer_test(other_port, sink, sink is udp_peer, False)
            if args.benchmark:
                benchmark('XHTTP with filtering', other_curl)
            # Limit one UUID across parallel requests, keep the other direct.
            stop(server)
            capped = server_config(dict(s, block_torrents=True), c,
                                   [dict(clients[0], limit_mbps=16), dict(clients[1], allow_torrents=True)],
                                   stats_address=f'127.0.0.1:{api_port}')
            capped['outbounds'][0] = server_cfg['outbounds'][0]
            relay_port = available_port()
            capped['outbounds'][1]['settings']['port'] = relay_port
            if os.name == 'nt':
                return_port = available_port()
                capped['inbounds'][1].update(listen='127.0.0.1', port=return_port)
                def connect():
                    return asyncio.open_connection('127.0.0.1', return_port)
            else:
                unix_path = str(root / 'return.sock')
                capped['inbounds'][1]['listen'] = unix_path
                def connect():
                    return asyncio.open_unix_connection(unix_path)
            capped['routing']['rules'][0]['webhook']['url'] = hook
            write(root / 'server.json', capped)
            async def measure():
                nonlocal server
                relay = await listen(capped, connect, relay_port)
                async with relay:
                    server = start(stack, [args.xray, 'run', '-config', str(root / 'server.json')], log)
                    wait_port(s['port'], server)
                    def transfer(command, upload=False):
                        if upload:
                            return subprocess.run(command + ['--data-binary', '@-', url], input=PAYLOAD,
                                                  check=True, capture_output=True).stdout
                        return subprocess.run(command + [url], check=True, capture_output=True).stdout
                    # Warm both clients, then time the same payload and destination.
                    await asyncio.to_thread(udp_probe, socks, resolvers=('127.0.0.1',), dns_port=dns_port)
                    for sink in (tcp_peer, udp_peer):
                        await asyncio.to_thread(peer_test, other_port, sink, sink is udp_peer, True)
                        await asyncio.to_thread(peer_test, backup_socks, sink, sink is udp_peer, False)
                    print('PASS: BitTorrent TCP and uTP blocked before rate limiting, exception reaches both peers.')
                    started = time.monotonic()
                    limited_tasks = [asyncio.create_task(asyncio.to_thread(transfer, cmd)) for cmd in (curl, backup_curl)]
                    assert await asyncio.to_thread(transfer, other_curl) == PAYLOAD
                    assert time.monotonic() - started < 2, 'Unrestricted UUID unexpectedly slowed'
                    results = await asyncio.gather(*limited_tasks)
                    elapsed = time.monotonic() - started
                    assert results == [PAYLOAD] * 2 and SOURCES[-3:] == ['127.0.0.2'] * 3
                    down = 16 * len(PAYLOAD) / elapsed / 1e6
                    started = time.monotonic()
                    assert await asyncio.to_thread(transfer, curl, True) == hashlib.sha256(PAYLOAD).hexdigest().encode()
                    up = 8 * len(PAYLOAD) / (time.monotonic() - started) / 1e6
                    print(f'16 Mbps limit: combined download {down:.2f} Mbps, upload {up:.2f} Mbps')
                    assert 7 < down < 17 and 7 < up < 17
                    _, usage = sample()
                    assert set(usage) == {c['uuid'], other['uuid']}
                    assert usage[c['uuid']]['downlink'] >= 2 * len(PAYLOAD)
                    assert usage[other['uuid']]['downlink'] >= len(PAYLOAD)
                    blocked = await asyncio.to_thread(subprocess.run, curl + ['--max-time', '4',
                        f'http://127.0.0.1:{private_port}/data'], capture_output=True)
                    assert blocked.returncode != 0
                    stop(server)
            asyncio.run(measure())
            events.flush(store, [v['id'] for v in clients])
            assert {k: (v['total'], v['day']) for k, v in store.blocks().items()} == {
                c['uuid']: (2, 2), other['uuid']: (2, 2)}
            print('PASS: each key counted TCP and uTP once, exception and ordinary traffic excluded.')
            write(root / 'server.json', server_cfg)
            server = start(stack, [args.xray, 'run', '-config', str(root / 'server.json')], log)
            wait_port(s['port'], server)
            for sink in (tcp_peer, udp_peer):
                peer_test(socks, sink, sink is udp_peer, True)
            # Exercise the production transaction with real core restarts, existing
            # clients and persistent traffic. Only network preflight and public exit
            # services are replaced with deterministic loopback checks on this lab.
            for name, value in [('settings', s), ('credentials', c), ('clients', clients)]:
                write(root / (name + '.json'), value)
            auth = root / 'admin.json'
            write(auth, dict(username='test', salt='test', password_hash='test', secret='test',
                domain=s['domain'], panel_path='/manage-' + 'a' * 32))
            s['panel_path'] = '/manage-' + 'a' * 32
            write(root / 'settings.json', s)
            original_profiles = [(root / name).read_bytes() for name in ('client.json', 'other.json')]
            original_link = client_url(s, c)
            def runner(command, **kwargs):
                nonlocal server
                if command[:3] == ['systemctl', 'restart', 'xray']:
                    stop(server)
                    server = start(stack, [args.xray, 'run', '-config', str(root / 'server.json')], log)
                    wait_port(s['port'], server)
                    return subprocess.CompletedProcess(command, 0)
                if command[0] == 'systemctl':
                    assert server.poll() is None
                    return subprocess.CompletedProcess(command, 0)
                return subprocess.run([args.xray, *command[1:]], **kwargs)
            manager = Manager(root, root / 'server.json', runner, auth)
            manager._install_config = lambda data: write(root / 'server.json', data)
            def collect(strict=False):
                epoch, values = sample()
                store.collect([v['id'] for v in clients], epoch, values)
            manager.collect_stats = collect
            def rotated_probe():
                for command in (curl, other_curl, backup_curl):
                    assert subprocess.run(command + [url], capture_output=True, check=True).stdout == PAYLOAD
                assert SOURCES[-2:] == ['127.0.0.3', '127.0.0.3'], SOURCES
                udp_probe(socks, resolvers=('127.0.0.1',), dns_port=dns_port)
            transaction = OutboundTransaction(manager)
            transaction.change('127.0.0.3', lambda *args: None, rotated_probe)
            new_s = json.loads((root / 'settings.json').read_text())
            assert client_url(new_s, c) == original_link
            assert original_profiles == [(root / name).read_bytes() for name in ('client.json', 'other.json')]
            def failed_probe():
                assert subprocess.run(curl + [url], capture_output=True, check=True).stdout == PAYLOAD
                assert SOURCES[-1] == '127.0.0.4'
                raise RuntimeError('Injected failure after the new source was in use')
            try:
                transaction.change('127.0.0.4', lambda *args: None, failed_probe)
            except RuntimeError as error:
                assert 'old settings and Xray config restored' in str(error)
            else:
                raise AssertionError('Failed probe was committed')
            rotated_probe()
            assert json.loads((root / 'settings.json').read_text()) == new_s
            assert not transaction.journal.exists()
            server_cfg = json.loads((root / 'server.json').read_text())
            collect()
            print('PASS: production outgoing-IP transaction and rollback, both existing keys/links, real new source, UDP, durable statistics.')
            before_restart = store.read()
            assert before_restart[other['uuid']]['download'] >= len(PAYLOAD)
            stop(server)
            server_cfg['inbounds'][0]['settings']['clients'] = [dict(id=c['uuid'], email=c['uuid'])]
            write(root / 'server.json', server_cfg)
            server = start(stack, [args.xray, 'run', '-config', str(root / 'server.json')], log)
            wait_port(s['port'], server)
            denied = subprocess.run(other_curl + ['--max-time', '4', url], capture_output=True)
            assert denied.returncode != 0, 'Revoked client still connects'
            revoked_port = available_port()
            write(root / 'revoked.json', client_config(s, other, socks_port=revoked_port,
                                                       address=s['inbound_ip'], backup=True))
            revoked = start(stack, [args.xray, 'run', '-config', str(root / 'revoked.json')], log)
            wait_port(revoked_port, revoked)
            rejected = [v.replace(str(socks), str(revoked_port)) for v in curl]
            assert subprocess.run(rejected + ['--max-time', '4', url], capture_output=True).returncode != 0
            assert subprocess.run(backup_curl + [url], capture_output=True, check=True).stdout == PAYLOAD
            print('PASS: shared rate limit, filtering and revocation on both ports.')
            assert subprocess.run(curl + [url], capture_output=True, check=True).stdout == PAYLOAD
            epoch, values = sample()
            store = TrafficStore(root / 'traffic.sqlite3')
            store.collect([c['uuid'], other['uuid']], epoch, values)
            after_restart = store.read()
            assert after_restart[c['uuid']]['download'] >= before_restart[c['uuid']]['download'] + len(PAYLOAD)
            assert after_restart[other['uuid']]['download'] == before_restart[other['uuid']]['download']
            assert after_restart[other['uuid']]['online'] is False
            print("PASS: real Nginx config, TLS1.3/H2, wrong SNI rejection, real XHTTP/REALITY,")
            print("4 MiB download + upload, UDP, private destination denial, two clients, revocation rejected, remaining client works, outbound source IP.")
            print('PASS: per-key traffic, online detection, durable counters across Xray restart and revoked-key history.')
        except Exception:
            log.flush()
            print((root / "process.log").read_text(errors="replace"), file=sys.stderr)
            raise


if __name__ == "__main__":
    main()
