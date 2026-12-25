"""Connection lifetime regressions for the production per-key relay."""
import asyncio
import gc
import sys
import unittest
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from limiter import listen


class LimiterTests(unittest.IsolatedAsyncioTestCase):
    async def test_parallel_half_closes_survive_gc_and_release_tasks(self):
        token = uuid.uuid4().bytes
        config = {'outbounds': [{'tag': 'limit-0-100',
                                'settings': {'id': str(uuid.UUID(bytes=token))}}]}
        loop = asyncio.get_running_loop()
        previous_handler = loop.get_exception_handler()
        errors, handlers = [], set()
        loop.set_exception_handler(lambda loop, context: errors.append(context['message']))

        async def backend(reader, writer):
            current = asyncio.current_task()
            handlers.add(current)
            try:
                data = await reader.read()
                await asyncio.sleep(0.03)
                writer.write(data)
                await writer.drain()
            except OSError:
                pass  # Some clients intentionally disconnect before the reply.
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except OSError:
                    pass
                handlers.discard(current)

        origin = await asyncio.start_server(backend, '127.0.0.1', 0)
        address = origin.sockets[0].getsockname()
        relay = await listen(config, lambda: asyncio.open_connection(*address), 0)
        port = relay.sockets[0].getsockname()[1]

        async def client(number):
            reader, writer = await asyncio.open_connection('127.0.0.1', port)
            payload = b'\0' + token + bytes([number]) * 32768
            try:
                writer.write(payload)
                await writer.drain()
                writer.write_eof()
                if number % 3:
                    self.assertEqual(await asyncio.wait_for(reader.read(), 5), payload)
            finally:
                writer.close()
                await writer.wait_closed()

        try:
            async with origin, relay:
                for _ in range(3):
                    tasks = [asyncio.create_task(client(i)) for i in range(24)]
                    try:
                        while not all(task.done() for task in tasks):
                            gc.collect()
                            await asyncio.sleep(0.005)
                        await asyncio.gather(*tasks)
                    finally:
                        for task in tasks:
                            task.cancel()
                        await asyncio.gather(*tasks, return_exceptions=True)
                def pending_relays():
                    return {task for task in asyncio.all_tasks()
                            if task.get_coro().__qualname__ in ('listen.<locals>.relay', 'pump', backend.__qualname__)}
                for _ in range(100):
                    if not pending_relays():
                        break
                    await asyncio.sleep(0.01)
                gc.collect()
                self.assertEqual(pending_relays(), set())
                self.assertEqual(errors, [])
        finally:
            loop.set_exception_handler(previous_handler)

    async def test_invalid_internal_tokens_never_reach_core(self):
        connections = 0

        async def connect():
            nonlocal connections
            connections += 1
            raise AssertionError('Invalid token reached the return connection')

        server = await listen({'outbounds': []}, connect, 0)
        async with server:
            reader, writer = await asyncio.open_connection('127.0.0.1', server.sockets[0].getsockname()[1])
            try:
                writer.write(b'\0' + uuid.uuid4().bytes)
                await writer.drain()
                self.assertEqual(await asyncio.wait_for(reader.read(), 2), b'')
                self.assertEqual(connections, 0)
            finally:
                writer.close()
                await writer.wait_closed()


if __name__ == '__main__':
    unittest.main()
