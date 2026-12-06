#!/usr/bin/env python3
"""Minimal pure-Python SOCKS5 server with a built-in HTTP echo target.

Used by `sonoma_stand.py --suite tunnel` so macOS guests can establish a real
`utun` or `SystemProxy` tunnel to the host (`10.0.2.2:<port>` under QEMU user
networking) and verify end-to-end traffic to an otherwise-unreachable TEST-NET-2
sentinel (`198.51.100.10:18080`) with zero external binaries or internet access.
"""

from __future__ import annotations

import ipaddress
import socket
import struct
import threading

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


def _relay(src: socket.socket, dst: socket.socket) -> None:
    try:
        while True:
            data = src.recv(16384)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def _handle_client(conn: socket.socket) -> None:
    try:
        conn.settimeout(10.0)
        # 1. SOCKS5 greeting: VER, NMETHODS, METHODS...
        header = _recv_exact(conn, 2)
        if header[0] != 0x05:
            return
        _recv_exact(conn, header[1])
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
        print(f'lab_proxy: CONNECT {host}:{port}', flush=True)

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
        else:
            # Forward real TCP targets (e.g. DoH resolver during Rosetun's tunnel
            # DNS readiness probe) so Native TUN passes full end-to-end checks.
            try:
                upstream = socket.create_connection((host, port), timeout=10.0)
            except OSError:
                conn.sendall(b'\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00')
                return
            conn.settimeout(None)
            upstream.settimeout(None)
            conn.sendall(b'\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00')
            t1 = threading.Thread(target=_relay, args=(conn, upstream), daemon=True)
            t2 = threading.Thread(target=_relay, args=(upstream, conn), daemon=True)
            t1.start()
            t2.start()
            t1.join()
            t2.join()
            try:
                upstream.close()
            except OSError:
                pass
    except (OSError, EOFError):
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass


class LabSocks5Server:
    """Background SOCKS5 server serving the built-in sentinel HTTP echo."""

    def __init__(self, host: str = '127.0.0.1', port: int = 0) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((host, port))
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
            threading.Thread(target=_handle_client, args=(conn,), daemon=True).start()

    def close(self) -> None:
        self._stop.set()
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
