"""Varredura de portas TCP (connect scan) e leitura de banners."""
from __future__ import annotations

import re
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

# porta -> (serviço, severidade se aberta, motivo)
IOT_PORTS: dict[int, tuple[str, str, str]] = {
    21: ("ftp", "alta", "FTP transmite credenciais em texto puro"),
    22: ("ssh", "info", "SSH exposto; confira se a senha padrão foi trocada"),
    23: ("telnet", "crítica", "Telnet sem criptografia, alvo clássico de botnets (Mirai)"),
    53: ("dns", "info", "Servidor DNS no dispositivo"),
    80: ("http", "média", "Painel web sem HTTPS"),
    443: ("https", "info", "Painel web HTTPS"),
    554: ("rtsp", "alta", "Stream de vídeo RTSP, frequentemente sem autenticação"),
    1883: ("mqtt", "alta", "MQTT sem TLS; broker pode aceitar conexões anônimas"),
    1900: ("upnp", "média", "UPnP pode abrir portas no roteador sozinho"),
    2323: ("telnet-alt", "crítica", "Telnet alternativo, comum em câmeras e DVRs"),
    5000: ("upnp/http", "média", "Serviço UPnP/HTTP auxiliar"),
    5683: ("coap", "média", "CoAP (UDP), não verificado nesta versão"),
    7547: ("tr-069", "alta", "Gerência remota CWMP do provedor; histórico de falhas graves"),
    8000: ("http-alt", "média", "Painel HTTP alternativo (comum em DVR/NVR)"),
    8080: ("http-proxy", "média", "Painel HTTP alternativo"),
    8443: ("https-alt", "info", "Painel HTTPS alternativo"),
    8883: ("mqtt-tls", "info", "MQTT com TLS"),
    8888: ("http-alt", "média", "Painel HTTP alternativo"),
    9000: ("http-alt", "média", "Painel HTTP alternativo"),
    37777: ("dahua-dvr", "alta", "Protocolo proprietário de DVR Dahua"),
    49152: ("upnp-http", "média", "Descrição UPnP do dispositivo"),
    50000: ("upnp-alt", "média", "Serviço UPnP"),
}

SEVERITY_ORDER = {"crítica": 0, "alta": 1, "média": 2, "baixa": 3, "info": 4}
TLS_PORTS = {443, 8443, 8883}
HTTP_PORTS = {80, 443, 5000, 8000, 8080, 8443, 8888, 9000, 49152}


@dataclass
class PortResult:
    port: int
    service: str
    severity: str
    reason: str
    banner: str | None = None


def _clean(text: str, limit: int = 160) -> str:
    text = re.sub(r"[^\x20-\x7e]+", " ", text).strip()
    return text[:limit]


def grab_banner(ip: str, port: int, timeout: float = 2.0) -> str | None:
    try:
        raw = socket.create_connection((ip, port), timeout=timeout)
    except OSError:
        return None
    try:
        sock = raw
        if port in TLS_PORTS:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE  # dispositivos IoT usam certificado autoassinado
            sock = ctx.wrap_socket(raw, server_hostname=ip)
        sock.settimeout(timeout)
        if port in HTTP_PORTS:
            sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode())
            data = sock.recv(2048).decode(errors="replace")
            status = data.split("\r\n", 1)[0]
            server = re.search(r"(?im)^server:\s*(.+)$", data)
            realm = re.search(r'(?im)^www-authenticate:.*realm="([^"]*)"', data)
            parts = [status]
            if server:
                parts.append(f"Server: {server.group(1).strip()}")
            if realm:
                parts.append(f"realm: {realm.group(1)}")
            return _clean(" | ".join(parts))
        data = sock.recv(512)
        return _clean(data.decode(errors="replace")) or None
    except (OSError, ssl.SSLError):
        return None
    finally:
        try:
            sock.close()
        except Exception:
            pass


def _is_open(ip: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def scan_host(ip: str, ports: list[int] | None = None, timeout: float = 0.8,
              banners: bool = True) -> list[PortResult]:
    ports = ports or sorted(p for p in IOT_PORTS if p not in (1900, 5683))  # UDP fora
    with ThreadPoolExecutor(max_workers=32) as ex:
        flags = list(ex.map(lambda p: _is_open(ip, p, timeout), ports))
    results = []
    for port, is_open in zip(ports, flags):
        if not is_open:
            continue
        service, sev, reason = IOT_PORTS.get(port, ("desconhecido", "baixa", "Porta aberta"))
        banner = grab_banner(ip, port) if banners else None
        results.append(PortResult(port, service, sev, reason, banner))
    return results


def guess_device_type(vendor: str | None, ports: list[PortResult],
                      upnp: dict[str, str], services: set[str]) -> str:
    text = " ".join(
        [vendor or "", upnp.get("SERVER", ""), upnp.get("ST", ""), " ".join(services)]
        + [p.banner or "" for p in ports]
    ).lower()
    open_ports = {p.port for p in ports}
    rules = [
        (("hikvision", "dahua", "axis", "rtsp", "ipcam", "dvr", "nvr", "camera"), "Câmera/DVR"),
        (("hue", "_hap", "homekit", "smartthings", "zigbee"), "Hub de automação"),
        (("chromecast", "_googlecast", "echo", "sonos", "_airplay", "_raop", "dlna", "mediarenderer"), "Mídia/assistente"),
        (("printer", "_ipp", "_pdl-datastream"), "Impressora"),
        (("espressif", "tuya", "shelly", "sonoff", "tasmota", "wemo"), "Tomada/sensor inteligente"),
        (("internetgatewaydevice", "router", "tp-link", "linksys"), "Roteador/gateway"),
        (("raspberry",), "Raspberry Pi / SBC"),
    ]
    for keys, label in rules:
        if any(k in text for k in keys):
            return label
    if 554 in open_ports or 37777 in open_ports:
        return "Câmera/DVR"
    if 1883 in open_ports:
        return "Dispositivo MQTT"
    return "Desconhecido"
