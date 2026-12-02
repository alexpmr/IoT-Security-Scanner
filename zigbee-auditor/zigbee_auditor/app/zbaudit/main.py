"""Ponto de entrada: modo add-on (painel web + auditoria periódica) ou linha de comando."""
from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import __version__, ha
from .checks import Config, audit
from .collect import collect
from .mqtt import MiniMQTT, MQTTError
from .report import placeholder_html, to_html, to_json, to_text

INGRESS_IP = "172.30.32.2"
# Nomes onde o broker costuma estar quando roda no próprio HA (add-on Mosquitto, ou porta do host).
BROKER_CANDIDATES = ["core-mosquitto", "homeassistant", "172.30.32.1"]


def normalize_host(host: str, port: int) -> tuple[str, int]:
    """Aceita 'mqtt://core-mosquitto:1883/', 'core-mosquitto:1883' ou só o nome."""
    h = host.strip()
    if "://" in h:
        h = h.split("://", 1)[1]
    h = h.split("/", 1)[0].strip()
    if h.count(":") == 1:
        name, p = h.split(":")
        if p.isdigit():
            h, port = name, int(p)
    return h, port


def resolves(host: str) -> bool:
    try:
        socket.getaddrinfo(host, None)
        return True
    except (OSError, UnicodeError):
        return False


def port_open(host: str, port: int, timeout: float = 2.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout):
            return True
    except OSError:
        return False


def log(msg: str) -> None:
    print(time.strftime("%H:%M:%S"), msg, flush=True)


class State:
    def __init__(self, path: Path | None):
        self.path = path
        self.data = {"seen": [], "notified": []}
        if path and path.exists():
            try:
                self.data.update(json.loads(path.read_text()))
            except ValueError:
                pass

    def save(self):
        if self.path:
            self.path.write_text(json.dumps(self.data))


class Auditor:
    def __init__(self, opts: dict, state: State):
        self.opts = opts
        self.state = state
        self.result = None
        self.status = "Ainda não auditado."
        self.lock = threading.Lock()
        self.wake = threading.Event()

    def mqtt_client(self) -> MiniMQTT:
        o = self.opts
        host, port = normalize_host(o.get("mqtt_host") or "", int(o.get("mqtt_port") or 1883))
        user, pwd, tls = o.get("mqtt_username"), o.get("mqtt_password"), o.get("mqtt_tls", False)
        tried = []
        self.svc_reason = ""
        if host:
            if resolves(host):
                log(f"Usando o broker configurado: {host}:{port}")
            else:
                tried.append(f"mqtt_host '{host}' (nome não encontrado)")
                log(f"mqtt_host '{host}' não resolve; vou procurar o broker sozinho")
                host = ""
        if not host and ha.available():
            svc, why = ha.mqtt_service()
            if svc and resolves(str(svc.get("host"))):
                host, port = svc.get("host"), int(svc.get("port", 1883))
                user, pwd, tls = svc.get("username"), svc.get("password"), bool(svc.get("ssl"))
                log(f"Broker obtido do Supervisor: {host}:{port}")
            else:
                why = why or f"host '{svc.get('host')}' não resolve"
                self.svc_reason = why
                log(f"Supervisor não forneceu o MQTT: {why}")
                tried.append(f"serviço MQTT do Supervisor ({why})")
        elif not host:
            self.svc_reason = "sem token do Supervisor"
        if not host:
            for cand in BROKER_CANDIDATES:
                if port_open(cand, port):
                    host = cand
                    log(f"Broker encontrado em {cand}:{port}")
                    break
                tried.append(f"{cand}:{port}")
        if not host:
            raise RuntimeError(
                "Broker MQTT não encontrado. Tentei: " + "; ".join(tried) + ". Deixe mqtt_host vazio "
                "(o add-on procura o Mosquitto sozinho) ou use o IP do Home Assistant, ex. 192.168.0.10.")
        self.broker = f"{host}:{port}"
        return MiniMQTT(host, int(port), user or None, pwd or None, use_tls=tls,
                        tls_insecure=bool(o.get("mqtt_tls_insecure", False)))

    def run_once(self):
        if not self.lock.acquire(blocking=False):
            return None
        try:
            self.status = "Auditando..."
            self.broker = ""
            o = self.opts
            snap = collect(self.mqtt_client(), o.get("base_topic", "zigbee2mqtt"),
                           request_map=o.get("request_networkmap", True),
                           map_timeout=o.get("networkmap_timeout_seconds", 180), log=log)
            seen = set(self.state.data["seen"])
            result = audit(snap, Config.from_options(o), previously_seen=seen or None)
            self.state.data["seen"] = sorted(seen | {d.ieee for d in result.devices})
            self.result = result
            self.status = f"Última auditoria: {result.summary['finished']}"
            log(to_text(result))
            self.publish(result)
            self.state.save()
            return result
        except Exception as e:  # noqa: BLE001 - mostrar qualquer falha no painel
            hint = ""
            if isinstance(e, MQTTError) and ("usuário" in str(e) or "autorizado" in str(e)):
                hint = (" Preencha mqtt_username e mqtt_password na aba Configuração do add-on "
                        "(os mesmos que o Zigbee2MQTT usa).")
                if getattr(self, "svc_reason", ""):
                    hint += f" Motivo de não ter usado o login do Mosquitto: {self.svc_reason}."
            where = f" (broker {self.broker})" if getattr(self, "broker", "") and not isinstance(e, RuntimeError) else ""
            self.status = f"Falha na auditoria{where}: {str(e).rstrip('.')}.{hint}"
            log(self.status)
            return None
        finally:
            self.lock.release()

    def publish(self, result):
        if not ha.available():
            return
        try:
            ha.set_sensor(result)
        except Exception as e:  # noqa: BLE001
            log(f"Não consegui atualizar o sensor no HA: {e}")
        if not self.opts.get("notify", True):
            return
        important = [f for f in result.all_findings() if f["severity"] in ("crítica", "alta")]
        notified = set(self.state.data["notified"])
        new = [f for f in important if f["id"] not in notified]
        # Esquece os achados resolvidos, para avisar de novo se voltarem.
        self.state.data["notified"] = sorted({f["id"] for f in important})
        if new:
            names = {d.ieee: d.name for d in result.devices}
            body = "\n".join(f"- **{f['severity']}** {f['title']}"
                             + (f" ({names.get(f['device'], f['device'])})" if f["device"] else "")
                             for f in new)
            try:
                ha.notify("Auditoria Zigbee: problemas novos",
                          body + "\n\nAbra o painel **Auditor Zigbee** para ver como corrigir.")
            except Exception as e:  # noqa: BLE001
                log(f"Não consegui criar a notificação no HA: {e}")

    def loop(self):
        interval = max(5, int(self.opts.get("scan_interval_minutes", 60))) * 60
        while True:
            self.run_once()
            self.wake.wait(interval)
            self.wake.clear()


def make_handler(auditor: Auditor, allowed: set | None):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _ok(self) -> bool:
            if allowed and self.client_address[0] not in allowed:
                self.send_error(403)
                return False
            return True

        def _send(self, body: str, ctype="text/html; charset=utf-8", code=200):
            data = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if not self._ok():
                return
            path = self.path.split("?")[0].rstrip("/").rsplit("/", 1)[-1]
            r = auditor.result
            if path == "report.json":
                self._send(to_json(r) if r else "{}", "application/json; charset=utf-8")
            elif path in ("", "index.html"):
                self._send(to_html(r, scan_button=True, status=auditor.status) if r
                           else placeholder_html(auditor.status))
            else:
                self.send_error(404)

        def do_POST(self):
            if not self._ok():
                return
            if self.path.rstrip("/").endswith("scan"):
                auditor.wake.set()
                auditor.status = "Auditoria pedida; atualize a página em alguns minutos."
                self.send_response(303)
                self.send_header("Location", "./")
                self.end_headers()
            else:
                self.send_error(404)
    return Handler


def run_addon():
    opts = json.loads(Path("/data/options.json").read_text())
    auditor = Auditor(opts, State(Path("/data/state.json")))
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    server = ThreadingHTTPServer(("0.0.0.0", 8099), make_handler(auditor, {INGRESS_IP}))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    log(f"Auditor Zigbee {__version__}. Painel no ingress (porta 8099). "
        f"Token do Supervisor: {'sim' if ha.available() else 'NÃO'}. Iniciando auditoria...")
    auditor.loop()


def run_cli(argv=None):
    p = argparse.ArgumentParser(prog="zbaudit", description="Auditoria somente leitura da rede Zigbee2MQTT.")
    p.add_argument("--host", required=True, help="IP/host do broker MQTT (ex. o IP do Home Assistant)")
    p.add_argument("--port", type=int, default=1883)
    p.add_argument("--user")
    p.add_argument("--password")
    p.add_argument("--tls", action="store_true")
    p.add_argument("--base-topic", default="zigbee2mqtt")
    p.add_argument("--no-networkmap", action="store_true", help="não pedir o mapa da rede")
    p.add_argument("--map-timeout", type=int, default=180)
    p.add_argument("--wifi", type=int, nargs="*", default=[], help="canais do seu Wi-Fi 2,4 GHz")
    p.add_argument("--known", nargs="*", default=[], help="IEEE dos dispositivos que você reconhece")
    p.add_argument("--lqi-warning", type=int, default=50)
    p.add_argument("--max-children", type=int, default=20)
    p.add_argument("--state", help="arquivo para lembrar dispositivos já vistos entre execuções")
    p.add_argument("--html")
    p.add_argument("--json")
    p.add_argument("--dump", help="salva os dados brutos coletados (para depuração)")
    a = p.parse_args(argv)
    opts = {"mqtt_host": a.host, "mqtt_port": a.port, "mqtt_username": a.user, "mqtt_password": a.password,
            "mqtt_tls": a.tls, "base_topic": a.base_topic, "request_networkmap": not a.no_networkmap,
            "networkmap_timeout_seconds": a.map_timeout, "wifi_channels": a.wifi, "known_devices": a.known,
            "lqi_warning": a.lqi_warning, "max_children": a.max_children}
    auditor = Auditor(opts, State(Path(a.state) if a.state else None))
    client = auditor.mqtt_client()
    snap = collect(client, a.base_topic, not a.no_networkmap, map_timeout=a.map_timeout, log=log)
    if a.dump:
        Path(a.dump).write_text(json.dumps(snap.to_dict(), ensure_ascii=False, indent=2), encoding="utf-8")
    seen = set(auditor.state.data["seen"])
    result = audit(snap, Config.from_options(opts), previously_seen=seen or None)
    auditor.state.data["seen"] = sorted(seen | {d.ieee for d in result.devices})
    auditor.state.save()
    print(to_text(result))
    if a.html:
        Path(a.html).write_text(to_html(result), encoding="utf-8")
        print(f"\nRelatório HTML: {a.html}")
    if a.json:
        Path(a.json).write_text(to_json(result), encoding="utf-8")
    c = result.counts()
    return 2 if c["crítica"] or c["alta"] else 0


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "addon":
        run_addon()
    else:
        sys.exit(run_cli())


if __name__ == "__main__":
    main()
