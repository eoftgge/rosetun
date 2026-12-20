"""Fake public API contract tests, not qemu.qmp integration qualification."""

from __future__ import annotations

from typing import Any
import asyncio
import json
from importlib.metadata import version, PackageNotFoundError
import socket
from contextlib import contextmanager
import tempfile
from pathlib import Path
import threading
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from tools.vm.matrix.qmp_adapter import Qmp, ByteRelay, ResetEvent
from tools.vm.matrix.diagnostics import StderrSink

try:
    INSTALLED = version('qemu.qmp') == '0.0.6' and hasattr(socket, 'AF_UNIX')
except PackageNotFoundError:
    INSTALLED = False


class Relay:
    client = object()
    def __init__(self, stream: Any) -> None:
        self.closed = False
    def close(self) -> None:
        self.closed = True


class Client:
    def __init__(self, **kwargs: Any) -> None:
        assert kwargs == {'readbuflen': 65536}
        self.events = SimpleNamespace(accept=None)
        self.listeners = []
        self.emit = True
        self.connected = False

    def remove_listener(self, listener: Any) -> Any:
        raise AssertionError('the real API forbids removing the default listener')

    @contextmanager
    def listener(self, names: Any = None, event_filter: Any = None) -> Any:
        class Listener:
            def __init__(self) -> None:
                self.queue = asyncio.Queue()
            async def get(self) -> Any:
                return await self.queue.get()
        listener = Listener()
        self.listeners.append((names, listener))
        try:
            yield listener
        finally:
            self.listeners.remove((names, listener))

    async def connect(self, stream: Any) -> None:
        self.connected = True

    async def disconnect(self) -> None:
        self.connected = False

    async def execute(self, name: Any) -> Any:
        if name == 'system_reset':
            listeners = [l for n, l in self.listeners if n == 'RESET']
            assert len(listeners) == 1, 'must subscribe before command'
            if self.emit:
                listeners[0].queue.put_nowait({'event': 'RESET'})
            await asyncio.sleep(0)
        return {}


class AdapterTests(unittest.TestCase):
    @unittest.skipUnless(hasattr(socket, 'AF_UNIX'), 'Unix sockets unavailable')
    def test_sequential_relays_close_duplicates_without_shutting_down_vm_endpoint(self) -> None:
        parent, guest = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        copies = []
        try:
            guest.settimeout(2)
            for _ in range(2):
                stream = parent.dup()
                copies.append(stream)
                relay = ByteRelay(stream)
                try:
                    relay.client.settimeout(2)
                    guest.sendall(b'reply')
                    self.assertEqual(b'reply', relay.client.recv(5))
                    relay.client.sendall(b'command')
                    self.assertEqual(b'command', guest.recv(7))
                finally:
                    relay.close()
                self.assertFalse(relay.thread.is_alive())
                self.assertEqual(-1, stream.fileno())
                self.assertGreaterEqual(parent.fileno(), 0)
            parent.close()
            self.assertEqual(b'', guest.recv(1))
        finally:
            parent.close()
            guest.close()
        self.assertTrue(all(stream.fileno() == -1 for stream in copies))

    def adapter(self) -> Any:
        adapter = Qmp(object(), client_factory=Client, relay_factory=Relay)
        self.addCleanup(adapter.close)
        adapter.handshake(0.1)
        return adapter

    def test_reset_before_command_response_is_retained(self) -> None:
        adapter = self.adapter()
        self.assertEqual({'event': 'RESET'}, adapter.command('system_reset', 0.1, event='RESET'))
        self.assertTrue(adapter.last_command_accepted)

    def test_command_response_without_event_times_out(self) -> None:
        adapter = self.adapter()
        adapter.client.emit = False
        with self.assertRaises(ValueError):
            adapter.command('system_reset', 0.01, event='RESET')
        self.assertTrue(adapter.last_command_accepted)
        self.assertFalse(adapter.valid)

    def test_unsupported_commands_and_event_limits(self) -> None:
        adapter = self.adapter()
        for timeout in (0, -1, True, float('nan'), float('inf'), 61):
            with self.assertRaises(ValueError):
                adapter.command('query-status', timeout)
        with self.assertRaises(ValueError):
            adapter.command('human-monitor-command', 0.1)
        class Message:
            def __bytes__(self) -> Any:
                return b'{}'
        for _ in range(128):
            self.assertFalse(adapter._event(Message()))
        with self.assertRaises(ValueError):
            adapter._event(Message())

    def test_a_reset_event_is_noted_as_the_guests_or_not_and_taken_once(self) -> None:
        adapter = self.adapter()
        class Message:
            def __init__(self, text: Any) -> None:
                self.text = text
            def __bytes__(self) -> Any:
                return self.text
        for raw in (b'{"event":"RESET","data":{"guest":true,"reason":"guest-reset"}}',
                    b'{"event":"RESET","data":{"guest":false,"reason":"host-qmp-system-reset"}}',
                    b'{"event":"RESET","data":{}}', b'{"event":"RESET"}', b'{"event":"STOP"}', b'not json',
                    b'{"event":"RESET","data":{"guest":"yes"}}'):
            adapter._event(Message(raw))
        self.assertEqual([ResetEvent(True, 'guest-reset', None), ResetEvent(False, 'host-qmp-system-reset', None),
                          ResetEvent(False), ResetEvent(False), ResetEvent(False)], adapter.take_resets())
        self.assertEqual([], adapter.take_resets())
        # Every event counts against the budget, the ones that say nothing as well.
        self.assertEqual(7, adapter.events)

    def test_a_reset_event_keeps_its_reason_and_qemus_time_and_nothing_malformed(self) -> None:
        adapter = self.adapter()

        class Message:
            def __init__(self, value: Any) -> None:
                self.text = json.dumps(value).encode()

            def __bytes__(self) -> Any:
                return self.text

        def reset(data: Any, stamp: Any) -> None:
            event = {'event': 'RESET', 'data': data}
            if stamp is not None:
                event['timestamp'] = stamp
            adapter._event(Message(event))
        reset({'guest': True, 'reason': 'guest-reset'}, {'seconds': 1700000000, 'microseconds': 67000})
        reset({'guest': True}, {'seconds': 5, 'microseconds': 0})
        # A reason that is not a short plain word is dropped, and a time that is not a pair of in-range integers too.
        reset({'guest': True, 'reason': 'a b\n'},{'seconds': 5, 'microseconds': 1000000})
        reset({'guest': True, 'reason': 7}, {'seconds': -1, 'microseconds': 0})
        reset({'guest': True, 'reason': 'x' * 65}, {'seconds': True, 'microseconds': 0})
        reset({'guest': True}, {'seconds': 1.5, 'microseconds': 0})
        reset({'guest': True}, None)
        self.assertEqual([ResetEvent(True, 'guest-reset', 1700000000067000), ResetEvent(True, None, 5000000),
                          ResetEvent(True)] + [ResetEvent(True)] * 4, adapter.take_resets())

    def test_pump_runs_the_loop_without_sending_a_command_or_spending_the_budget(self) -> None:
        adapter = self.adapter()
        adapter.pump(0.01)
        self.assertEqual(0, adapter.calls)
        adapter.valid = False
        with self.assertRaises(ValueError):
            adapter.pump(0.01)

    def test_quit_keeps_the_last_command_after_ordinary_commands_are_exhausted(self) -> None:
        adapter = self.adapter()
        for _ in range(127):
            adapter.command('query-status', 0.1)
        for name in ('query-status', 'stop', 'system_powerdown'):
            with self.assertRaisesRegex(ValueError, 'qmp-command-limit'):
                adapter.command(name, 0.1)
        self.assertTrue(adapter.valid)
        self.assertEqual({}, adapter.command('quit', 0.1))
        with self.assertRaisesRegex(ValueError, 'qmp-command-limit'):
            adapter.command('quit', 0.1)

    def test_byte_relay_overflow_closes_only_owned_sockets(self) -> None:
        class Stream:
            closed = False
            def setblocking(self, value: Any) -> None:
                pass
            def recv(self, size: Any) -> Any:
                return b'xx'
            def close(self) -> None:
                self.closed = True
        relay = ByteRelay.__new__(ByteRelay)
        relay.stream, relay.peer = Stream(), Stream()
        relay.stop = threading.Event()
        relay.limit = 1
        relay.failed = False
        relay.counts, relay.reserve = [0, 0], None
        with patch('select.select', return_value=([relay.stream], [], [])):
            relay._run()
        self.assertTrue(relay.failed)
        self.assertTrue(relay.stream.closed and relay.peer.closed)

    def test_relay_close_failure_attempts_every_endpoint_and_blocks_confirmation(self) -> None:
        from unittest.mock import Mock
        relay = ByteRelay.__new__(ByteRelay)
        relay.stop = threading.Event()
        relay.client, relay.stream, relay.peer = Mock(), Mock(), Mock()
        relay.thread = Mock()
        relay.thread.is_alive.return_value = False
        relay.stream.close.side_effect = OSError('cannot confirm close')
        with self.assertRaisesRegex(ValueError, 'relay-close-unconfirmed'):
            relay.close()
        relay.client.close.assert_called_once()
        relay.peer.close.assert_called_once()
        relay.stream.close.side_effect = None
        relay.close()

    def test_relay_thread_start_failure_closes_new_pair(self) -> None:
        from unittest.mock import Mock
        client, peer, external = Mock(), Mock(), Mock()
        with patch('socket.AF_UNIX', 1, create=True), patch(
                'socket.socketpair', return_value=(client, peer)), patch(
                'threading.Thread.start', side_effect=RuntimeError('thread unavailable')):
            with self.assertRaises(RuntimeError):
                ByteRelay(external)
        client.close.assert_called_once()
        peer.close.assert_called_once()
        # Construction did not transfer the caller's stream to a worker.
        external.close.assert_not_called()

    def test_byte_relay_flushes_a_reply_before_peer_eof(self) -> None:
        class Stream:
            def __init__(self) -> None:
                self.blocks = [b'reply', b'']
                self.sent = bytearray()
            def setblocking(self, value: Any) -> None:
                pass
            def recv(self, size: Any) -> Any:
                return self.blocks.pop(0)
            def send(self, block: Any) -> Any:
                self.sent.extend(block)
                return len(block)
            def close(self) -> None:
                pass
        relay = ByteRelay.__new__(ByteRelay)
        relay.stream, relay.peer = Stream(), Stream()
        relay.stop = threading.Event()
        relay.limit, relay.failed = 100, False
        relay.counts, relay.reserve = [0, 0], None
        with patch('select.select', side_effect=[([relay.stream], [], []),
                                                ([relay.stream], [relay.peer], [])]):
            relay._run()
        self.assertEqual(b'reply', relay.peer.sent)
        self.assertFalse(relay.failed)


class StderrTests(unittest.TestCase):
    def test_cross_chunk_token_redaction_and_bounded_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'stderr.log'
            token = 'a' * 64
            sink = StderrSink(path, token, limit=100)
            sink.feed(b'prefix' + token[:20].encode())
            sink.feed(token[20:].encode() + b'x' * 1000)
            sink.feed(b'', final=True)
            sink.close()
            self.assertTrue(sink.overflow)
            self.assertLessEqual(path.stat().st_size, 100)
            self.assertNotIn(token.encode(), path.read_bytes())
            self.assertIn(b'[owner-redacted]', path.read_bytes())

    def test_stuck_reader_has_bounded_close_and_can_be_retried(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            gate = threading.Event()
            class Pipe:
                def read(self, size: Any) -> Any:
                    gate.wait(5)
                    return b''
                def close(self) -> None:
                    pass
            sink = StderrSink(Path(directory) / 'stderr.log', 'b' * 64)
            sink.start(Pipe())
            try:
                with self.assertRaises(ValueError):
                    sink.close()
            finally:
                gate.set()
                sink.thread.join(timeout=1)
                sink.close()


@unittest.skipUnless(INSTALLED, 'optional qemu.qmp 0.0.6 and Unix socket support')
class InstalledAdapterTests(unittest.TestCase):
    def test_public_client_reads_an_unsolicited_reset_while_the_loop_pumps(self) -> None:
        parent, peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        errors = []
        release = threading.Event()

        def server() -> None:
            try:
                peer.settimeout(3)
                with peer.makefile('rwb', buffering=0) as stream:
                    def send(value: Any) -> None:
                        stream.write(json.dumps(value).encode() + b'\r\n')
                    send({'QMP': {'version': {'qemu': {'major': 10, 'minor': 0, 'micro': 0},
                                             'package': 'synthetic'}, 'capabilities': []}})
                    buffer = bytearray()
                    while True:
                        buffer.extend(stream.read(1))
                        try:
                            negotiate = json.loads(buffer)
                            break
                        except ValueError:
                            pass
                    send({'return': {}, 'id': negotiate['id']} if 'id' in negotiate else {'return': {}})
                    release.wait(3)
                    for guest in (True, False):
                        send({'event': 'RESET', 'data': {'guest': guest, 'reason': 'synthetic'},
                              'timestamp': {'seconds': 0, 'microseconds': 0}})
                    stream.read(1)
            except BaseException as error:
                errors.append(type(error).__name__)
            finally:
                peer.close()

        thread = threading.Thread(target=server, daemon=True)
        thread.start()
        adapter = Qmp(parent)
        try:
            adapter.handshake(2)
            adapter.pump(0.05)
            self.assertEqual([], adapter.take_resets())
            release.set()
            adapter.pump(0.5)
            # The library hands over its own message type; the adapter reads its bytes.
            self.assertEqual([True, False], [event.guest for event in adapter.take_resets()])
            self.assertEqual(2, adapter.events)
        finally:
            adapter.close()
            thread.join(timeout=3)
        self.assertEqual([], errors)

    def test_public_client_accepts_socket_and_reset_before_reply(self) -> None:
        parent, peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        errors = []
        observations = []

        def server() -> None:
            try:
                peer.settimeout(3)
                with peer.makefile('rwb', buffering=0) as stream:
                    def send(value: Any) -> None:
                        stream.write(json.dumps(value).encode() + b'\r\n')
                    def request() -> Any:
                        # QMP clients need not append newlines to commands.
                        buffer = bytearray()
                        while len(buffer) < 4096:
                            block = stream.read(1)
                            if not block:
                                raise EOFError
                            buffer.extend(block)
                            try:
                                return json.loads(buffer)
                            except ValueError:
                                pass
                        raise AssertionError('oversize test request')
                    send({'QMP': {'version': {'qemu': {'major': 10, 'minor': 0, 'micro': 0},
                                             'package': 'synthetic'}, 'capabilities': []}})
                    negotiate = request()
                    observations.append(negotiate)
                    assert negotiate['execute'] == 'qmp_capabilities'
                    reply = {'return': {}}
                    if 'id' in negotiate:
                        reply['id'] = negotiate['id']
                    send(reply)
                    reset = request()
                    assert reset['execute'] == 'system_reset'
                    send({'event': 'RESET', 'data': {},
                          'timestamp': {'seconds': 0, 'microseconds': 0}})
                    send({'return': {}, 'id': reset['id']})
                    stream.read(1)
            except BaseException as error:
                errors.append(type(error).__name__)
            finally:
                peer.close()

        thread = threading.Thread(target=server, daemon=True)
        thread.start()
        adapter = Qmp(parent)
        try:
            try:
                adapter.handshake(2)
            except ValueError:
                raise AssertionError((observations, errors)) from None
            self.assertEqual({'event': 'RESET'}, adapter.command('system_reset', 2, event='RESET'))
            self.assertTrue(adapter.last_command_accepted)
            self.assertEqual(1, adapter.events)
            self.assertTrue(adapter.client.events.empty())
            self.assertEqual((), tuple(adapter.client.events.history))
        finally:
            adapter.close()
            thread.join(timeout=3)
        self.assertFalse(thread.is_alive())
        self.assertEqual([], errors)
