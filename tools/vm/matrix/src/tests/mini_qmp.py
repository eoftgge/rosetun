"""The part of qemu.qmp's QMPClient the adapters use, for offline tests over real sockets.

Not a qualification of qemu.qmp: the installed-library tests stay as they are.
"""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
import json
import socket
from types import SimpleNamespace
from typing import Any


class ExecuteError(Exception):
    pass


class MiniClient:
    def __init__(self, readbuflen: int = 65536) -> None:
        self.events = SimpleNamespace(accept=lambda event: False)
        self.await_greeting = True
        self.negotiate = True
        self.runstate = SimpleNamespace(name='IDLE')
        self.limit = readbuflen
        self.reader: asyncio.StreamReader | None = None
        self.writer: asyncio.StreamWriter | None = None
        self.task: asyncio.Future[None] | None = None
        self.ident = 0

    async def connect(self, sock: socket.socket) -> None:
        self.reader, self.writer = await asyncio.open_unix_connection(sock=sock, limit=self.limit)
        self.runstate.name = 'RUNNING'
        if self.await_greeting:
            greeting = await self._read()
            if 'QMP' not in greeting:
                raise ValueError('no greeting')
        # Like the library's reader, a task reads while the loop runs, so an event arrives with no command sent.
        self.replies: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue()
        self.task = asyncio.ensure_future(self._reader())
        if self.negotiate:
            await self.execute('qmp_capabilities')

    async def _read(self) -> dict[str, Any]:
        assert self.reader is not None
        line = await self.reader.readline()
        if not line:
            raise EOFError('peer closed')
        return json.loads(line)

    async def _reader(self) -> None:
        while True:
            try:
                message = await self._read()
            except (EOFError, OSError, ValueError):
                await self.replies.put(None)
                return
            if 'event' in message:
                self.events.accept(json.dumps(message).encode())
            else:
                await self.replies.put(message)

    async def execute(self, name: str, arguments: Mapping[str, Any] | None = None) -> Any:
        assert self.writer is not None
        self.ident += 1
        request: dict[str, Any] = {'execute': name, 'id': self.ident}
        if arguments is not None:
            request['arguments'] = arguments
        self.writer.write(json.dumps(request).encode() + b'\n')
        await self.writer.drain()
        while True:
            message = await self.replies.get()
            if message is None:
                raise EOFError('peer closed')
            if message.get('id') != self.ident:
                continue
            if 'error' in message:
                raise ExecuteError(message['error'].get('class'))
            return message['return']

    async def disconnect(self) -> None:
        if self.task is not None:
            self.task.cancel()
        if self.writer is not None:
            self.writer.close()
            try:
                await self.writer.wait_closed()
            except (OSError, ConnectionError):
                pass
        self.runstate.name = 'IDLE'
