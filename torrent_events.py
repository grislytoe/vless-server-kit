"""Receive Xray block notifications locally. Never retain or log the raw event."""
import json
import os
from pathlib import Path
import socket
import socketserver
import struct
import threading
import time
import uuid


class BlockEvents:
    def __init__(self):
        self.lock = threading.Lock()
        self.pending = {}

    def record(self, event, now=None):
        now = int(time.time() if now is None else now)
        if (not isinstance(event, dict) or event.get('inboundTag') != 'vless-xhttp'
                or event.get('outboundTag') != 'block-bittorrent'
                or event.get('protocol') != 'bittorrent' or event.get('network') not in ('tcp', 'udp')):
            raise ValueError('Unexpected route')
        identity, ts = event.get('email'), event.get('ts')
        if (not isinstance(identity, str) or str(uuid.UUID(identity)) != identity
                or type(ts) is not int or abs(ts - now) > 60):
            raise ValueError('Invalid event')
        key = (identity, ts // 60)
        with self.lock:
            if key not in self.pending and len(self.pending) >= 4096:
                raise ValueError('Batch full')
            count, latest = self.pending.get(key, (0, 0))
            self.pending[key] = (count + 1, max(latest, ts))

    def flush(self, store, identities):
        # Manager serializes flushes under the installation lock. Do not hold
        # the receiver lock across SQLite I/O or lose a batch on write failure.
        with self.lock:
            batch = self.pending.copy()
        store.save_blocks(identities, batch)
        with self.lock:
            for key, (saved, _) in batch.items():
                count, latest = self.pending[key]
                if count == saved:
                    del self.pending[key]
                else:
                    self.pending[key] = (count - saved, latest)


class Notification(socketserver.StreamRequestHandler):
    timeout = 1

    def handle(self):
        try:
            if self.rfile.readline(128) != b'POST / HTTP/1.1\r\n':
                return
            length = None
            for _ in range(24):
                line = self.rfile.readline(1024)
                if line == b'\r\n':
                    break
                name, sep, value = line.partition(b':')
                if not sep or not line.endswith(b'\r\n') or name.lower() == b'transfer-encoding':
                    return
                if name.lower() == b'content-length':
                    if length is not None or not value.strip().isdigit():
                        return
                    length = int(value)
            else:
                return
            if length is None or not 1 <= length <= 8192:
                return
            body = self.rfile.read(length)
            if len(body) != length:
                return
            self.server.events.record(json.loads(body))
            self.wfile.write(b'HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n')
        except (OSError, ValueError, RecursionError):
            return


def listen(events):
    import grp
    import pwd

    uid = pwd.getpwnam('xray').pw_uid
    gid = grp.getgrnam('xray').gr_gid

    class LocalReceiver(socketserver.UnixStreamServer):
        request_queue_size = 512

        def verify_request(self, request, address):
            peer = request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
            return struct.unpack('3i', peer)[1] == uid

        def handle_error(self, request, client_address):
            print('Block notification unavailable.', flush=True)

    path = Path('/run/vless-events/block.sock')
    os.chown(path.parent, 0, gid)
    os.chmod(path.parent, 0o750)
    path.unlink(missing_ok=True)
    receiver = LocalReceiver(str(path), Notification)
    receiver.events = events
    os.chown(path, 0, gid)
    os.chmod(path, 0o620)
    threading.Thread(target=receiver.serve_forever, daemon=True).start()
    return receiver
