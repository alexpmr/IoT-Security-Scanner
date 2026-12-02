"""Relatórios: tabela no terminal, JSON e HTML simples."""
from __future__ import annotations

import html
import json
from dataclasses import asdict
from datetime import datetime

from .ports import SEVERITY_ORDER


def device_to_dict(d) -> dict:
    return {
        "ip": d.ip,
        "mac": d.mac,
        "vendor": d.vendor,
        "hostname": d.hostname,
        "type": getattr(d, "device_type", None),
        "sources": sorted(d.sources),
        "upnp": d.upnp,
        "mdns_services": sorted(d.mdns_services),
        "open_ports": [asdict(p) for p in d.open_ports],
        "findings": sorted(d.findings, key=lambda f: SEVERITY_ORDER.get(f["severity"], 9)),
        "risk": risk_level(d),
    }


def risk_level(d) -> str:
    sevs = [f["severity"] for f in d.findings]
    if not sevs:
        return "ok"
    return min(sevs, key=lambda s: SEVERITY_ORDER.get(s, 9))


def build_findings(d) -> None:
    """Converte portas abertas em achados (credenciais já foram adicionadas antes)."""
    for p in d.open_ports:
        if p.severity != "info":
            d.findings.append({
                "severity": p.severity, "port": p.port,
                "title": f"Porta {p.port}/{p.service} aberta: {p.reason}",
                "fix": FIXES.get(p.service, "Desative o serviço se não for usado."),
            })
    if d.upnp:
        d.findings.append({
            "severity": "baixa", "port": 1900,
            "title": "Responde a SSDP/UPnP",
            "fix": "Desative o UPnP no roteador se não precisar de abertura automática de portas.",
        })


FIXES = {
    "telnet": "Desative o Telnet no painel do dispositivo ou atualize o firmware.",
    "telnet-alt": "Desative o Telnet no painel do dispositivo ou atualize o firmware.",
    "ftp": "Desative o FTP ou troque por SFTP.",
    "http": "Use HTTPS no painel e troque a senha de fábrica.",
    "http-alt": "Use HTTPS no painel e troque a senha de fábrica.",
    "http-proxy": "Use HTTPS no painel e troque a senha de fábrica.",
    "upnp/http": "Desative o UPnP se não for usado.",
    "upnp-http": "Desative o UPnP se não for usado.",
    "dahua-dvr": "Atualize o firmware do DVR e bloqueie a porta 37777 no roteador.",
    "rtsp": "Exija senha no RTSP e não exponha a câmera para a internet.",
    "mqtt": "Ative autenticação e TLS no broker MQTT.",
    "tr-069": "Peça ao provedor para restringir o TR-069 ou atualize o firmware.",
}


def print_table(devices, out=print) -> None:
    out("")
    out(f"{'IP':<16}{'MAC':<19}{'Fabricante':<28}{'Tipo':<24}{'Risco':<9}Portas")
    out("-" * 110)
    for d in devices:
        ports = ",".join(str(p.port) for p in d.open_ports) or "-"
        out(f"{d.ip:<16}{(d.mac or '?'):<19}{(d.vendor or '?')[:27]:<28}"
            f"{(getattr(d, 'device_type', None) or '?')[:23]:<24}{risk_level(d):<9}{ports}")
    out("")
    for d in devices:
        if not d.findings:
            continue
        out(f"== {d.ip} ({d.vendor or 'fabricante desconhecido'})")
        for f in sorted(d.findings, key=lambda f: SEVERITY_ORDER.get(f["severity"], 9)):
            out(f"   [{f['severity'].upper():<7}] {f['title']}")
            out(f"             -> {f['fix']}")
    out("")


def to_json(devices, meta: dict) -> str:
    return json.dumps(
        {"meta": meta, "devices": [device_to_dict(d) for d in devices]},
        ensure_ascii=False, indent=2,
    )


_COLORS = {"crítica": "#b3261e", "alta": "#d9480f", "média": "#b58100",
           "baixa": "#2b6cb0", "info": "#555", "ok": "#2f855a"}


def to_html(devices, meta: dict) -> str:
    rows = []
    for d in devices:
        risk = risk_level(d)
        findings = "".join(
            f"<li><b style='color:{_COLORS.get(f['severity'])}'>{html.escape(f['severity'])}</b> "
            f"{html.escape(f['title'])}<br><small>{html.escape(f['fix'])}</small></li>"
            for f in sorted(d.findings, key=lambda f: SEVERITY_ORDER.get(f["severity"], 9))
        ) or "<li>Nenhum problema encontrado</li>"
        ports = ", ".join(f"{p.port}/{p.service}" for p in d.open_ports) or "-"
        rows.append(
            f"<tr><td>{d.ip}<br><small>{html.escape(d.hostname or '')}</small></td>"
            f"<td>{d.mac or '?'}</td><td>{html.escape(d.vendor or '?')}</td>"
            f"<td>{html.escape(getattr(d, 'device_type', '') or '?')}</td>"
            f"<td style='color:{_COLORS.get(risk)};font-weight:bold'>{risk}</td>"
            f"<td>{html.escape(ports)}</td><td><ul>{findings}</ul></td></tr>"
        )
    return f"""<!doctype html><html lang="pt-BR"><meta charset="utf-8">
<title>Relatório IoT {html.escape(meta['network'])}</title>
<style>body{{font-family:system-ui,sans-serif;margin:24px;background:#fafafa;color:#222}}
table{{border-collapse:collapse;width:100%;background:#fff}}td,th{{border:1px solid #ddd;padding:8px;vertical-align:top;text-align:left}}
th{{background:#eee}}ul{{margin:0;padding-left:18px}}small{{color:#666}}</style>
<h1>Relatório de segurança IoT</h1>
<p>Rede {html.escape(meta['network'])} · {html.escape(meta['finished'])} · {len(devices)} dispositivos ·
verificação de credenciais: {'sim' if meta['creds_checked'] else 'não'}</p>
<table><tr><th>IP</th><th>MAC</th><th>Fabricante</th><th>Tipo</th><th>Risco</th><th>Portas</th><th>Achados</th></tr>
{''.join(rows)}</table></html>"""


def now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")
