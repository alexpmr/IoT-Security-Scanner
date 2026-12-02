"""Broker MQTT falso que imita o Zigbee2MQTT, para os testes."""
import json
import socket
import struct
import threading


def enc_len(n):
    out = bytearray()
    while True:
        d, n = n % 128, n // 128
        out.append(d | (0x80 if n else 0))
        if not n:
            return bytes(out)


def pub(topic, payload, retain=True):
    t = topic.encode()
    body = struct.pack("!H", len(t)) + t + json.dumps(payload).encode()
    return bytes([0x30 | (1 if retain else 0)]) + enc_len(len(body)) + body


class FakeZ2M:
    def __init__(self, retained: dict, live: dict, networkmap: dict | None,
                 require_auth=None, base="zigbee2mqtt"):
        self.retained, self.live, self.networkmap = retained, live, networkmap
        self.require_auth, self.base = require_auth, base
        self.srv = socket.socket()
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(1)
        self.port = self.srv.getsockname()[1]
        self.map_requests = []
        self.published = []
        threading.Thread(target=self._serve, daemon=True).start()

    def _read(self, c):
        h = c.recv(1)
        if not h:
            return None, None
        mult = length = 0
        mult = 1
        while True:
            b = c.recv(1)[0]
            length += (b & 0x7F) * mult
            if not b & 0x80:
                break
            mult *= 128
        body = b""
        while len(body) < length:
            body += c.recv(length - len(body))
        return h[0], body

    def _serve(self):
        while True:  # ignora conexões que só testam a porta e fecham
            c, _ = self.srv.accept()
            h, body = self._read(c)
            if h is not None:
                break
            c.close()
        flags = body[7]
        idx = 10
        cl = struct.unpack("!H", body[idx:idx + 2])[0]; idx += 2 + cl
        user = pwd = None
        if flags & 0x80:
            ul = struct.unpack("!H", body[idx:idx + 2])[0]; user = body[idx + 2:idx + 2 + ul].decode(); idx += 2 + ul
        if flags & 0x40:
            pl = struct.unpack("!H", body[idx:idx + 2])[0]; pwd = body[idx + 2:idx + 2 + pl].decode()
        if self.require_auth and (user, pwd) != self.require_auth:
            c.sendall(b"\x20\x02\x00\x05"); c.close(); return
        c.sendall(b"\x20\x02\x00\x00")
        while True:
            h, body = self._read(c)
            if h is None or h >> 4 == 14:
                break
            t = h >> 4
            if t == 8:  # SUBSCRIBE
                c.sendall(b"\x90\x03" + body[:2] + b"\x00")
                for topic, payload in self.retained.items():
                    c.sendall(pub(f"{self.base}/{topic}", payload))
                for topic, payload in self.live.items():
                    c.sendall(pub(f"{self.base}/{topic}", payload, retain=False))
            elif t == 3:
                tl = struct.unpack("!H", body[:2])[0]
                topic = body[2:2 + tl].decode()
                payload = json.loads(body[2 + tl:])
                self.published.append(topic)
                if topic.endswith("bridge/request/networkmap"):
                    self.map_requests.append(payload)
                    if self.networkmap is not None:
                        resp = {"data": {"routes": False, "type": "raw", "value": self.networkmap},
                                "status": "ok", "transaction": payload.get("transaction")}
                        c.sendall(pub(f"{self.base}/bridge/response/networkmap", resp, retain=False))
            elif t == 12:
                c.sendall(b"\xd0\x00")
        c.close()
