#!/usr/bin/env python3
"""Minimal pure-Python SOCKS5 server with a built-in HTTP echo target.

Used by `sonoma_stand.py --suite tunnel` so macOS guests can establish a real
`utun` or `SystemProxy` tunnel to the host (`10.0.2.2:<port>` under QEMU user
networking) and verify end-to-end traffic to an otherwise-unreachable TEST-NET-2
sentinel (`198.51.100.10:18080`) with a separate, pinned DoH readiness destination.
"""

from __future__ import annotations

import ipaddress
import socket
import struct
import threading
import select
import time

SENTINEL_HOST = '198.51.100.10'
SENTINEL_PORT = 18080
SENTINEL_BODY = b'ROSETUN-TUNNEL-OK'
SENTINEL_HTTP_RESPONSE = (
    b'HTTP/1.1 200 OK\r\n'
    b'Content-Type: text/plain\r\n'
    b'Content-Length: ' + str(len(SENTINEL_BODY)).encode('ascii') + b'\r\n'
    b'Connection: close\r\n'
    b'\r\n'
    + SENTINEL_BODY
)


def _recv_exact(conn: socket.socket, size: int) -> bytes:
    buf = bytearray()
    while len(buf) < size:
        chunk = conn.recv(size - len(buf))
        if not chunk:
            raise EOFError('unexpected EOF on SOCKS5 socket')
        buf.extend(chunk)
    return bytes(buf)


def _relay(client: socket.socket, upstream: socket.socket) -> None:
    deadline = time.monotonic() + 60
    upstream.settimeout(10)
    while (remaining := deadline - time.monotonic()) > 0:
        ready, _, _ = select.select([client, upstream], [], [], min(10, remaining))
        if not ready:
            return
        for source in ready:
            data = source.recv(16384)
            if not data:
                return
            (upstream if source is client else client).sendall(data)


def _handle_client(conn: socket.socket, resolver: str) -> None:
    try:
        conn.settimeout(10.0)
        # 1. SOCKS5 greeting: VER, NMETHODS, METHODS...
        header = _recv_exact(conn, 2)
        if header[0] != 0x05:
            return
        if 0 not in _recv_exact(conn, header[1]):
            conn.sendall(b'\x05\xff')
            return
        conn.sendall(b'\x05\x00')  # No authentication required.

        # 2. SOCKS5 request: VER, CMD, RSV, ATYP, DST.ADDR, DST.PORT
        req = _recv_exact(conn, 4)
        if req[0] != 0x05 or req[1] != 0x01:  # Only CONNECT.
            conn.sendall(b'\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00')
            return
        atyp = req[3]
        if atyp == 0x01:
            host = str(ipaddress.IPv4Address(_recv_exact(conn, 4)))
        elif atyp == 0x03:
            length = _recv_exact(conn, 1)[0]
            host = _recv_exact(conn, length).decode('utf-8', errors='replace')
        elif atyp == 0x04:
            host = str(ipaddress.IPv6Address(_recv_exact(conn, 16)))
        else:
            conn.sendall(b'\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00')
            return
        port = struct.unpack('!H', _recv_exact(conn, 2))[0]

        if host == SENTINEL_HOST and port == SENTINEL_PORT:
            conn.sendall(b'\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00')
            # Drain HTTP request headers (best-effort) and send the echo response.
            data = b''
            while b'\r\n\r\n' not in data and len(data) < 8192:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                data += chunk
            conn.sendall(SENTINEL_HTTP_RESPONSE)
        elif atyp in (1, 4) and host == resolver and port == 443:
            with socket.create_connection((resolver, 443), timeout=10) as upstream:
                conn.sendall(b'\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00')
                _relay(conn, upstream)
        else:
            conn.sendall(b'\x05\x02\x00\x01\x00\x00\x00\x00\x00\x00')
    except (OSError, EOFError):
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass


class LabSocks5Server:
    """Background SOCKS5 server serving the built-in sentinel HTTP echo."""

    def __init__(self, resolver: str, *, bind_host: str = '127.0.0.1') -> None:
        address = ipaddress.ip_address(resolver)
        if not address.is_global or address.is_multicast or '%' in resolver:
            raise ValueError('macos.doh_ip must be a public unicast IP')
        bind_addr = str(ipaddress.IPv4Address(bind_host))
        self._resolver = str(address)
        self._slots = threading.BoundedSemaphore(16)
        self._clients: set[socket.socket] = set()
        self._lock = threading.Lock()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((bind_addr, 0))
        self._sock.listen(32)
        self._sock.settimeout(0.5)
        self.host, self.port = self._sock.getsockname()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with self._lock:
                if self._stop.is_set() or not self._slots.acquire(blocking=False):
                    conn.close()
                    continue
                self._clients.add(conn)
            threading.Thread(target=self._client, args=(conn,), daemon=True).start()

    def _client(self, conn: socket.socket) -> None:
        timer = threading.Timer(75, self._expire, args=(conn,))
        try:
            timer.start()
            _handle_client(conn, self._resolver)
        finally:
            timer.cancel()
            with self._lock:
                self._clients.discard(conn)
            self._slots.release()

    @staticmethod
    def _expire(conn: socket.socket) -> None:
        try:
            conn.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def close(self) -> None:
        self._stop.set()
        with self._lock:
            for client in self._clients:
                self._expire(client)
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)

    def __enter__(self) -> LabSocks5Server:
        self.start()
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
