"""Descoberta de dispositivos na rede local, só com a biblioteca padrão.

Técnicas (todas passivas ou de baixo impacto):
  * sondagem TCP rápida em portas comuns para "acordar" hosts e preencher o ARP;
  * leitura da tabela ARP do sistema (MAC de cada IP);
  * SSDP/UPnP (M-SEARCH multicast) para nome, modelo e fabricante;
  * mDNS/DNS-SD (consulta multicast) para serviços anunciados;
  * DNS reverso para o nome do host.
"""
from __future__ import annotations

import ipaddress
import platform
import re
import socket
import struct
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from .oui import normalize_mac

ALIVE_PROBE_PORTS = (80, 443, 22, 23, 554, 8080, 1883, 5000, 8443, 7547, 49152)


@dataclass
class Device:
    ip: str
    mac: str | None = None
    vendor: str | None = None
    hostname: str | None = None
    sources: set[str] = field(default_factory=set)
    upnp: dict[str, str] = field(default_factory=dict)
    mdns_services: set[str] = field(default_factory=set)
    open_ports: list = field(default_factory=list)  # list[ports.PortResult]
    findings: list = field(default_factory=list)  # list[dict]


# ---------------------------------------------------------------- rede local
def guess_local_network() -> str:
    """Estimativa da sub-rede /24 da interface com rota padrão."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.0.2.1", 9))  # TEST-NET, nenhum pacote é enviado (UDP)
        ip = s.getsockname()[0]
    finally:
        s.close()
    return str(ipaddress.ip_network(f"{ip}/24", strict=False))


def ensure_private(network: str) -> ipaddress.IPv4Network:
    net = ipaddress.ip_network(network, strict=False)
    if not net.is_private:
        raise ValueError(
            f"{net} não é uma faixa privada. Este scanner é só para a sua rede local."
        )
    if net.num_addresses > 4096:
        raise ValueError(f"{net} é grande demais para o protótipo (máx. /20).")
    return net


# ---------------------------------------------------------------- sondagem TCP
def _tcp_alive(ip: str, timeout: float) -> bool:
    for port in ALIVE_PROBE_PORTS:
        try:
            with socket.create_connection((ip, port), timeout=timeout):
                return True
        except ConnectionRefusedError:
            return True  # RST = host existe
        except OSError:
            continue
    return False


def sweep(net: ipaddress.IPv4Network, timeout: float = 0.4, workers: int = 128) -> set[str]:
    hosts = [str(h) for h in net.hosts()]
    with ThreadPoolExecutor(max_workers=workers) as ex:
        alive = ex.map(lambda ip: (ip, _tcp_alive(ip, timeout)), hosts)
        return {ip for ip, ok in alive if ok}


# ---------------------------------------------------------------- tabela ARP
_ARP_LINE = re.compile(
    r"(?P<ip>\d+\.\d+\.\d+\.\d+)\)?[^\n]*?(?P<mac>(?:[0-9a-fA-F]{1,2}[:-]){5}[0-9a-fA-F]{1,2})"
)


def parse_arp_output(text: str) -> dict[str, str]:
    table = {}
    for m in _ARP_LINE.finditer(text):
        mac = normalize_mac(
            ":".join(p.zfill(2) for p in re.split("[:-]", m.group("mac")))
        )
        if mac and mac not in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"):
            table[m.group("ip")] = mac
    return table


def read_arp_table() -> dict[str, str]:
    proc = Path("/proc/net/arp")
    if proc.exists():
        return parse_arp_output(proc.read_text())
    try:
        raw = subprocess.run(["arp", "-a"], capture_output=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return {}
    # No Windows a saída vem na página de código OEM (ex. cp850, "dinâmico");
    # só IPs e MACs importam, então trocar acentos por "?" é seguro.
    return parse_arp_output(raw.decode("ascii", errors="replace"))


# ---------------------------------------------------------------- SSDP / UPnP
SSDP_ADDR = ("239.255.255.250", 1900)
SSDP_MSEARCH = (
    "M-SEARCH * HTTP/1.1\r\n"
    "HOST: 239.255.255.250:1900\r\n"
    'MAN: "ssdp:discover"\r\n'
    "MX: 2\r\n"
    "ST: ssdp:all\r\n\r\n"
).encode()


def parse_ssdp_response(data: bytes) -> dict[str, str]:
    headers = {}
    for line in data.decode(errors="replace").split("\r\n")[1:]:
        k, sep, v = line.partition(":")
        if sep:
            headers[k.strip().upper()] = v.strip()
    return headers


def ssdp_discover(wait: float = 3.0) -> dict[str, dict[str, str]]:
    found: dict[str, dict[str, str]] = {}
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
    s.settimeout(0.5)
    try:
        s.sendto(SSDP_MSEARCH, SSDP_ADDR)
        end = time.time() + wait
        while time.time() < end:
            try:
                data, (ip, _) = s.recvfrom(65507)
            except OSError:  # timeout, ou WSAECONNRESET no Windows
                continue
            h = parse_ssdp_response(data)
            entry = found.setdefault(ip, {})
            for key in ("SERVER", "LOCATION", "ST", "USN"):
                if key in h and key not in entry:
                    entry[key] = h[key]
    except OSError:
        pass
    finally:
        s.close()
    return found


# ---------------------------------------------------------------- mDNS
MDNS_ADDR = ("224.0.0.251", 5353)


def _encode_name(name: str) -> bytes:
    return b"".join(bytes([len(p)]) + p.encode() for p in name.strip(".").split(".")) + b"\0"


def _read_name(data: bytes, off: int, depth: int = 0) -> tuple[str, int]:
    labels = []
    while off < len(data) and depth < 20:
        length = data[off]
        if length == 0:
            return ".".join(labels), off + 1
        if length & 0xC0 == 0xC0:
            ptr = struct.unpack("!H", data[off:off + 2])[0] & 0x3FFF
            name, _ = _read_name(data, ptr, depth + 1)
            labels.append(name)
            return ".".join(labels), off + 2
        labels.append(data[off + 1:off + 1 + length].decode(errors="replace"))
        off += 1 + length
    return ".".join(labels), off


def parse_mdns_ptrs(data: bytes) -> set[str]:
    """Extrai os alvos de registros PTR de uma resposta mDNS."""
    out: set[str] = set()
    try:
        _, _, qd, an, ns, ar = struct.unpack("!6H", data[:12])
        off = 12
        for _ in range(qd):
            _, off = _read_name(data, off)
            off += 4
        for _ in range(an + ns + ar):
            _, off = _read_name(data, off)
            rtype, _, _, rdlen = struct.unpack("!HHIH", data[off:off + 10])
            off += 10
            if rtype == 12:  # PTR
                target, _ = _read_name(data, off)
                out.add(target)
            off += rdlen
    except (struct.error, IndexError):
        pass
    return out


def mdns_discover(wait: float = 3.0) -> dict[str, set[str]]:
    query = struct.pack("!6H", 0, 0, 1, 0, 0, 0) + _encode_name(
        "_services._dns-sd._udp.local"
    ) + struct.pack("!HH", 12, 1)
    found: dict[str, set[str]] = {}
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
    s.settimeout(0.5)
    try:
        s.sendto(query, MDNS_ADDR)
        end = time.time() + wait
        while time.time() < end:
            try:
                data, (ip, _) = s.recvfrom(9000)
            except OSError:  # timeout, ou WSAECONNRESET no Windows
                continue
            services = {p.replace(".local", "") for p in parse_mdns_ptrs(data)}
            found.setdefault(ip, set()).update(services)
    except OSError:
        pass
    finally:
        s.close()
    return found


# ---------------------------------------------------------------- tudo junto
def reverse_dns(ip: str) -> str | None:
    try:
        return socket.gethostbyaddr(ip)[0]
    except OSError:
        return None


def discover(network: str, timeout: float = 0.4, multicast: bool = True,
             log=print) -> dict[str, Device]:
    net = ensure_private(network)
    devices: dict[str, Device] = {}

    def dev(ip: str) -> Device:
        return devices.setdefault(ip, Device(ip=ip))

    log(f"[*] Varredura TCP em {net} ({net.num_addresses - 2} endereços)...")
    for ip in sweep(net, timeout=timeout):
        dev(ip).sources.add("tcp")

    if multicast:
        log("[*] Consultando SSDP/UPnP e mDNS...")
        for ip, info in ssdp_discover().items():
            if ipaddress.ip_address(ip) in net:
                d = dev(ip)
                d.sources.add("ssdp")
                d.upnp.update(info)
        for ip, services in mdns_discover().items():
            if ipaddress.ip_address(ip) in net:
                d = dev(ip)
                d.sources.add("mdns")
                d.mdns_services.update(services)

    for ip, mac in read_arp_table().items():
        if ipaddress.ip_address(ip) in net:
            d = dev(ip)
            d.mac = mac
            d.sources.add("arp")

    with ThreadPoolExecutor(max_workers=32) as ex:
        for d, name in zip(devices.values(), ex.map(reverse_dns, list(devices))):
            d.hostname = name
    return dict(sorted(devices.items(), key=lambda kv: ipaddress.ip_address(kv[0])))
