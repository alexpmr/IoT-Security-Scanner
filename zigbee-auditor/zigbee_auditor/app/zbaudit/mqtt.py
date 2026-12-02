"""Cliente MQTT 3.1.1 mínimo (só biblioteca padrão).

Suporta o que o auditor precisa: CONNECT com usuário/senha, TLS opcional,
SUBSCRIBE com QoS 0, PUBLISH QoS 0, PINGREQ e DISCONNECT.
"""
from __future__ import annotations

import select
import socket
import ssl
import struct
import time

CONNACK_ERRORS = {
    1: "versão de protocolo recusada",
    2: "client id recusado",
    3: "broker indisponível",
    4: "usuário ou senha inválidos",
    5: "não autorizado",
}


class MQTTError(Exception):
    pass


def _enc_str(s: str) -> bytes:
    b = s.encode("utf-8")
    return struct.pack("!H", len(b)) + b


def _enc_len(n: int) -> bytes:
    out = bytearray()
    while True:
        d, n = n % 128, n // 128
        out.append(d | (0x80 if n else 0))
        if not n:
            return bytes(out)


class MiniMQTT:
    def __init__(self, host: str, port: int = 1883, username: str | None = None,
                 password: str | None = None, client_id: str = "zigbee-auditor",
                 use_tls: bool = False, tls_insecure: bool = False,
                 timeout: float = 10.0, keepalive: int = 60):
        self.host, self.port = host, port
        self.username = username or None
        self.password = password or None
        self.client_id = client_id
        self.use_tls, self.tls_insecure = use_tls, tls_insecure
        self.timeout, self.keepalive = timeout, keepalive
        self.sock: socket.socket | None = None
        self._pid = 0
        self._last_send = 0.0

    # -- conexão -----------------------------------------------------------
    def connect(self) -> None:
        sock = socket.create_connection((self.host, self.port), self.timeout)
        if self.use_tls:
            ctx = ssl.create_default_context()
            if self.tls_insecure:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(sock, server_hostname=self.host)
        sock.settimeout(self.timeout)
        self.sock = sock
        flags = 0x02  # clean session
        payload = _enc_str(self.client_id)
        if self.username is not None:
            flags |= 0x80
            payload += _enc_str(self.username)
            if self.password is not None:
                flags |= 0x40
                payload += _enc_str(self.password)
        vh = _enc_str("MQTT") + bytes([4, flags]) + struct.pack("!H", self.keepalive)
        self._send(0x10, vh + payload)
        try:
            ptype, _flags, body = self._read_packet()
            if ptype != 2 or len(body) < 2:
                raise MQTTError("resposta inesperada do broker")
            if body[1]:
                raise MQTTError(f"conexão recusada: {CONNACK_ERRORS.get(body[1], body[1])}")
        except BaseException:
            sock.close()
            self.sock = None
            raise

    def disconnect(self) -> None:
        if self.sock:
            try:
                self._send(0xE0, b"")
            except OSError:
                pass
            self.sock.close()
            self.sock = None

    # -- envio -------------------------------------------------------------
    def subscribe(self, topics: list[str]) -> None:
        self._pid = (self._pid % 65535) + 1
        body = struct.pack("!H", self._pid) + b"".join(_enc_str(t) + b"\x00" for t in topics)
        self._send(0x82, body)

    def publish(self, topic: str, payload: bytes | str, retain: bool = False) -> None:
        if isinstance(payload, str):
            payload = payload.encode("utf-8")
        self._send(0x30 | (1 if retain else 0), _enc_str(topic) + payload)

    def _send(self, header: int, body: bytes) -> None:
        assert self.sock is not None
        self.sock.sendall(bytes([header]) + _enc_len(len(body)) + body)
        self._last_send = time.monotonic()

    # -- leitura -----------------------------------------------------------
    def _recv_exact(self, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise MQTTError("o broker fechou a conexão")
            buf += chunk
        return bytes(buf)

    def _read_packet(self) -> tuple[int, int, bytes]:
        first = self._recv_exact(1)[0]
        mult, length = 1, 0
        for _ in range(4):
            b = self._recv_exact(1)[0]
            length += (b & 0x7F) * mult
            if not b & 0x80:
                break
            mult *= 128
        body = self._recv_exact(length) if length else b""
        return first >> 4, first & 0x0F, body

    def _readable(self, wait: float) -> bool:
        if isinstance(self.sock, ssl.SSLSocket) and self.sock.pending():
            return True
        r, _, _ = select.select([self.sock], [], [], wait)
        return bool(r)

    def loop(self, on_message, until=lambda: False, max_seconds: float = 10.0) -> bool:
        """Processa mensagens até `until()` ser verdadeiro ou o tempo acabar.

        Retorna True se `until()` foi satisfeito.
        """
        deadline = time.monotonic() + max_seconds
        while True:
            if until():
                return True
            now = time.monotonic()
            if now >= deadline:
                return False
            if now - self._last_send > min(30, self.keepalive / 2):
                self._send(0xC0, b"")  # PINGREQ
            if not self._readable(min(0.5, deadline - now)):
                continue
            ptype, flags, body = self._read_packet()
            if ptype == 3:  # PUBLISH
                qos = (flags >> 1) & 3
                tlen = struct.unpack("!H", body[:2])[0]
                topic = body[2:2 + tlen].decode("utf-8", "replace")
                idx = 2 + tlen
                if qos:
                    pid = body[idx:idx + 2]
                    idx += 2
                    if qos == 1:
                        self._send(0x40, pid)  # PUBACK
                on_message(topic, body[idx:], bool(flags & 1))
