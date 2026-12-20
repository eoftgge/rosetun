"""Bounded stderr sink with streaming owner-token redaction; never publish raw logs."""

from __future__ import annotations

import os
from pathlib import Path
import threading
from typing import BinaryIO, IO


class StderrSink:
    def __init__(self, path: Path, token: str, limit: int = 256 * 1024, *, append: bool = False) -> None:
        self.file: IO[bytes] = path.open('ab' if append else 'xb', buffering=0)
        self.token: bytes = token.encode()
        self.limit = limit
        self.total = path.stat().st_size if append else 0
        self.pending = b''
        self.overflow = False
        self.error = False
        self.thread: threading.Thread | None = None
        self.pipe: BinaryIO | None = None

    def feed(self, block: bytes, final: bool = False) -> None:
        self.total += len(block)
        if self.total > self.limit:
            self.overflow = True
        block = block[:max(0, self.limit - (self.total - len(block)))]
        self.pending += block
        self.pending = self.pending.replace(self.token, b'[owner-redacted]')
        cut = len(self.pending) if final else max(0, len(self.pending) - len(self.token) + 1)
        self.file.write(self.pending[:cut])
        self.pending = self.pending[cut:]

    def start(self, pipe: BinaryIO) -> None:
        self.pipe = pipe

        def drain() -> None:
            try:
                while block := pipe.read(4096):
                    self.feed(block)
                self.feed(b'', final=True)
            except (OSError, ValueError):
                self.error = True

        self.thread = threading.Thread(target=drain, daemon=True)
        self.thread.start()

    def close(self) -> None:
        if self.thread is not None:
            self.thread.join(timeout=1)
            if self.thread.is_alive():
                # Raw unbuffered pipe: closing does not wait on a reader lock.
                if self.pipe is not None:
                    self.pipe.close()
                self.thread.join(timeout=1)
            if self.thread.is_alive():
                raise ValueError('stderr-reader-close-unconfirmed')
        if self.pipe is not None:
            self.pipe.close()
        if not self.file.closed:
            self.file.flush()
            os.fsync(self.file.fileno())
            self.file.close()
        if self.error:
            raise ValueError('stderr-evidence-failed')
