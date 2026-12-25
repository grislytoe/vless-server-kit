"""Run as xray. Pace only the local VLESS hops selected by routing.user."""
import asyncio
import json
import os
from pathlib import Path
import socket
import sys
import time
import uuid

CONFIG = '/usr/local/etc/xray/config.json'
CORE = '/usr/local/bin/xray'
RETURN = '/run/xray-stats/limit.sock'
PORT = 26870


class Pacer:
    """One FIFO per direction per key. A short credit absorbs scheduler jitter."""
    def __init__(self, mbps):
        self.rate = mbps * 125000
        self.chunk = min(65536, max(1024, self.rate // 200))
        self.next = 0.0
        self.lock = asyncio.Lock()

    async def charge(self, size):
        async with self.lock:
            now = time.monotonic()
            self.next = max(self.next, now - 0.015) + size / self.rate
            if self.next > now:
                await asyncio.sleep(self.next - now)


async def pump(reader, writer, pacer):
    while True:
        data = await reader.read(pacer.chunk)
        if not data:
            writer.write_eof()
            return
        await pacer.charge(len(data))
        writer.write(data)
        await writer.drain()


def limits(config):
    result = {}
    for outbound in config['outbounds']:
        if outbound['tag'].startswith('limit-'):
            rate = int(outbound['tag'].split('-')[2])
            token = uuid.UUID(outbound['settings']['id']).bytes
            if not 1 <= rate <= 10000 or token in result:
                raise ValueError('Invalid per-key limiter configuration')
            result[token] = (Pacer(rate), Pacer(rate))
    return result


async def listen(config, connect, port=PORT):
    budgets = limits(config)
    # asyncio keeps only weak references to Tasks. In particular, after a TCP
    # half-close a relay awaiting its other direction can otherwise be collected.
    # The server retains this callback and its set until connections finish.
    active = set()

    async def relay(reader, writer):
        current = asyncio.current_task()
        active.add(current)
        peer = None
        tasks = []
        try:
            # The first 17 bytes of a raw VLESS request are version + UUID.
            # Only Xray-generated internal tokens are accepted, never public IDs.
            header = await asyncio.wait_for(reader.readexactly(17), 3)
            if header[0] != 0 or header[1:] not in budgets:
                return
            up, down = budgets[header[1:]]
            source, peer = await asyncio.wait_for(connect(), 3)
            await up.charge(len(header))
            peer.write(header)
            tasks = [asyncio.create_task(pump(reader, peer, up)),
                     asyncio.create_task(pump(source, writer, down))]
            await asyncio.gather(*tasks)
        except (OSError, asyncio.IncompleteReadError, asyncio.TimeoutError):
            pass
        finally:
            try:
                for task in tasks:
                    task.cancel()
                if tasks:
                    await asyncio.gather(*tasks, return_exceptions=True)
                streams = [writer] + ([peer] if peer else [])
                for stream in streams:
                    stream.close()
                for stream in streams:
                    try:
                        await asyncio.wait_for(stream.wait_closed(), 3)
                    except (OSError, asyncio.TimeoutError):
                        stream.transport.abort()
            finally:
                active.discard(current)

    return await asyncio.start_server(relay, '127.0.0.1', port, backlog=256)


async def run(config, command):
    # Bind before starting the core. Port conflicts fail the systemd start and
    # trigger the manager's rollback. There is no unlimited fallback route.
    server = await listen(config, lambda: asyncio.open_unix_connection(RETURN))
    async with server:
        child = await asyncio.create_subprocess_exec(*command)
        return await child.wait()


def ready(config):
    # ExecStartPost keeps restart synchronous until the new core is listening.
    paths = [config['api']['listen']]
    if limits(config):
        paths.append(RETURN)
    for _ in range(160):
        try:
            for path in paths:
                with socket.socket(socket.AF_UNIX) as probe:
                    probe.settimeout(0.1)
                    probe.connect(path)
            return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError('Xray did not open its private sockets')


if __name__ == '__main__':
    data = json.loads(Path(CONFIG).read_text(encoding='utf-8'))
    if sys.argv[1:] == ['--ready']:
        ready(data)
    else:
        command = [CORE, 'run', '-config', CONFIG]
        if not limits(data):
            os.execv(CORE, command)
        sys.exit(asyncio.run(run(data, command)))
