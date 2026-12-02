"""Coleta os dados que o Zigbee2MQTT publica no MQTT.

Somente leitura: o único envio é o pedido de mapa da rede
(`bridge/request/networkmap`), que lê as tabelas de vizinhos dos routers e
não altera nenhuma configuração.
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass, field

from .mqtt import MiniMQTT


@dataclass
class Snapshot:
    base_topic: str = "zigbee2mqtt"
    broker: str = ""
    anonymous: bool = False
    info: dict | None = None
    devices: list = field(default_factory=list)
    states: dict = field(default_factory=dict)        # friendly_name -> último estado
    availability: dict = field(default_factory=dict)  # friendly_name -> online/offline
    networkmap: dict | None = None
    networkmap_error: str | None = None
    started: float = 0.0
    finished: float = 0.0

    def to_dict(self) -> dict:
        return dict(self.__dict__)

    @classmethod
    def from_dict(cls, d: dict) -> "Snapshot":
        s = cls()
        for k, v in d.items():
            if hasattr(s, k):
                setattr(s, k, v)
        return s


def _json(payload: bytes):
    try:
        return json.loads(payload.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return payload.decode("utf-8", "replace").strip()


class Collector:
    def __init__(self, base_topic: str = "zigbee2mqtt"):
        self.base = base_topic.strip("/")
        self.snap = Snapshot(base_topic=self.base)
        self.transaction = f"zbaudit-{int(time.time())}"
        self.map_done = False

    def on_message(self, topic: str, payload: bytes, retain: bool) -> None:
        if not topic.startswith(self.base + "/"):
            return
        rest = topic[len(self.base) + 1:]
        if rest == "bridge/info":
            data = _json(payload)
            if isinstance(data, dict):
                self.snap.info = data
        elif rest == "bridge/devices":
            data = _json(payload)
            if isinstance(data, list):
                self.snap.devices = data
        elif rest == "bridge/response/networkmap":
            data = _json(payload)
            if not isinstance(data, dict):
                return
            tr = data.get("transaction")
            if tr not in (None, self.transaction):
                return
            if data.get("status") == "ok":
                value = (data.get("data") or {}).get("value")
                if isinstance(value, dict):
                    self.snap.networkmap = value
            else:
                self.snap.networkmap_error = str(data.get("error") or "erro desconhecido")
            self.map_done = True
        elif rest.startswith("bridge/"):
            return
        elif rest.endswith("/availability"):
            data = _json(payload)
            state = data.get("state") if isinstance(data, dict) else data
            self.snap.availability[rest[: -len("/availability")]] = str(state)
        elif rest.endswith(("/set", "/get")) or "/set/" in rest or "/get/" in rest:
            return
        else:
            data = _json(payload)
            if isinstance(data, dict):
                self.snap.states.setdefault(rest, {}).update(data)

    def bridge_ready(self) -> bool:
        return self.snap.info is not None and bool(self.snap.devices)


def collect(client: MiniMQTT, base_topic: str = "zigbee2mqtt", request_map: bool = True,
            wait_bridge: float = 15, map_timeout: float = 180, listen: float = 15,
            log=print) -> Snapshot:
    c = Collector(base_topic)
    c.snap.started = time.time()
    c.snap.broker = f"{client.host}:{client.port}"
    c.snap.anonymous = client.username is None
    client.connect()
    try:
        client.subscribe([f"{c.base}/#"])
        log(f"Conectado a {c.snap.broker}; aguardando {c.base}/bridge/info e bridge/devices...")
        if not client.loop(c.on_message, c.bridge_ready, wait_bridge):
            raise RuntimeError(
                f"O Zigbee2MQTT não publicou {c.base}/bridge/info e bridge/devices em "
                f"{wait_bridge:.0f}s. Confira o base_topic e se o Zigbee2MQTT está rodando.")
        log(f"{len(c.snap.devices)} dispositivos no Zigbee2MQTT.")
        if request_map:
            log("Pedindo o mapa da rede (pode levar alguns minutos em redes grandes)...")
            client.publish(f"{c.base}/bridge/request/networkmap", json.dumps(
                {"type": "raw", "routes": False, "transaction": c.transaction}))
            if not client.loop(c.on_message, lambda: c.map_done, map_timeout):
                c.snap.networkmap_error = f"sem resposta em {map_timeout:.0f}s"
        # Escuta um pouco mais para pegar estados (linkquality, update, bateria).
        client.loop(c.on_message, max_seconds=listen)
    finally:
        client.disconnect()
    c.snap.finished = time.time()
    return c.snap
