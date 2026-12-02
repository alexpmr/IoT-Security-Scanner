"""Identificação de fabricante pelo prefixo OUI do endereço MAC.

A tabela embutida é pequena e focada em marcas comuns de IoT. Para cobertura
completa, baixe a lista oficial do IEEE (https://standards-oui.ieee.org/oui/oui.txt)
e passe com --oui-file.
"""
from __future__ import annotations

import re
from pathlib import Path

BUILTIN_OUI = {
    "B8:27:EB": "Raspberry Pi Foundation",
    "DC:A6:32": "Raspberry Pi Trading",
    "E4:5F:01": "Raspberry Pi Trading",
    "24:0A:C4": "Espressif (ESP32/ESP8266)",
    "30:AE:A4": "Espressif (ESP32/ESP8266)",
    "84:F3:EB": "Espressif (ESP32/ESP8266)",
    "A4:CF:12": "Espressif (ESP32/ESP8266)",
    "EC:FA:BC": "Espressif (ESP32/ESP8266)",
    "50:02:91": "Espressif (ESP32/ESP8266)",
    "D8:F1:5B": "Espressif (ESP32/ESP8266)",
    "44:65:0D": "Amazon (Echo/Fire)",
    "FC:65:DE": "Amazon (Echo/Fire)",
    "74:C2:46": "Amazon (Echo/Fire)",
    "F0:F0:A4": "Amazon (Echo/Fire)",
    "18:B4:30": "Google Nest",
    "64:16:66": "Google Nest",
    "F4:F5:D8": "Google",
    "54:60:09": "Google (Chromecast/Home)",
    "00:17:88": "Philips Hue (Signify)",
    "EC:B5:FA": "Philips Hue (Signify)",
    "50:C7:BF": "TP-Link",
    "B0:BE:76": "TP-Link",
    "98:DA:C4": "TP-Link",
    "68:FF:7B": "TP-Link",
    "00:12:17": "Cisco-Linksys",
    "C0:56:27": "Belkin (Wemo)",
    "94:10:3E": "Belkin (Wemo)",
    "44:19:B6": "Hangzhou Hikvision",
    "BC:AD:28": "Hangzhou Hikvision",
    "C0:56:E3": "Hangzhou Hikvision",
    "3C:EF:8C": "Dahua Technology",
    "90:02:A9": "Dahua Technology",
    "00:40:8C": "Axis Communications",
    "AC:CC:8E": "Axis Communications",
    "2C:AA:8E": "Wyze Labs",
    "D0:3F:27": "Wyze Labs",
    "7C:78:B2": "Wyze Labs",
    "00:62:6E": "Tuya Smart",
    "D8:1F:12": "Tuya Smart",
    "10:D5:61": "Tuya Smart",
    "A0:92:08": "Tuya Smart",
    "48:E1:E9": "Xiaomi / Meross",
    "28:6C:07": "Xiaomi",
    "78:11:DC": "Xiaomi",
    "04:CF:8C": "Xiaomi",
    "00:1D:C9": "GainSpan (módulos Wi-Fi IoT)",
    "B4:E6:2D": "Shelly (Allterco)",
    "C4:5B:BE": "Shelly (Allterco)",
    "00:04:A3": "Microchip Technology",
    "00:1E:C0": "Microchip Technology",
    "B0:B2:1C": "Sonoff (ITEAD)",
    "34:94:54": "Sonoff (ITEAD)",
    "00:0E:58": "Sonos",
    "5C:AA:FD": "Sonos",
    "00:09:B0": "Onkyo",
    "F8:04:2E": "Samsung SmartThings",
    "28:6D:97": "Samsung SmartThings",
    "00:1A:11": "Google",
    "3C:5A:B4": "Google",
    "00:E0:4C": "Realtek (genérico)",
    "00:0C:29": "VMware (máquina virtual)",
    "08:00:27": "VirtualBox (máquina virtual)",
}

_HEX = re.compile(r"[0-9A-Fa-f]")


def normalize_mac(mac: str) -> str | None:
    digits = "".join(_HEX.findall(mac or ""))
    if len(digits) != 12:
        return None
    return ":".join(digits[i:i + 2] for i in range(0, 12, 2)).upper()


def load_oui_file(path: str | Path) -> dict[str, str]:
    """Lê o formato oui.txt do IEEE ("AA-BB-CC   (hex)\tFabricante")."""
    table: dict[str, str] = {}
    for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        if "(hex)" in line:
            prefix, _, vendor = line.partition("(hex)")
            key = prefix.strip().replace("-", ":").upper()
            if len(key) == 8:
                table[key] = vendor.strip()
    return table


class VendorLookup:
    def __init__(self, extra: dict[str, str] | None = None):
        self.table = dict(BUILTIN_OUI)
        if extra:
            self.table.update(extra)

    def lookup(self, mac: str | None) -> str | None:
        norm = normalize_mac(mac or "")
        if not norm:
            return None
        first = int(norm[:2], 16)
        if first & 0x02:  # bit "locally administered": MAC aleatório/privado
            return self.table.get(norm[:8]) or "MAC aleatório (privacidade)"
        return self.table.get(norm[:8])
