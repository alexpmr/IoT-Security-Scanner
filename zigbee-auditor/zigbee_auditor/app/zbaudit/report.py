"""Relatórios: texto, JSON e HTML (mesmo estilo do iotscan)."""
from __future__ import annotations

import html
import json
import time
from datetime import datetime

from .checks import SEVERITY_ORDER

COLORS = {"crítica": "#b3261e", "alta": "#d9480f", "média": "#b58100",
          "baixa": "#2b6cb0", "info": "#555", "ok": "#2f855a"}
TYPES = {"Coordinator": "Coordenador", "Router": "Router", "EndDevice": "Dispositivo final"}


def to_json(result) -> str:
    return json.dumps(result.to_dict(), ensure_ascii=False, indent=2)


def to_text(result) -> str:
    s, c = result.summary, result.counts()
    lines = [f"Auditoria Zigbee · {s['finished']} · Z2M {s['z2m_version']} · canal {s['channel']} · "
             f"{s['devices']} dispositivos · mapa: {s['networkmap']}",
             "Problemas: " + (", ".join(f"{v} {k}" for k, v in c.items() if v) or "nenhum"), ""]
    for f in result.all_findings():
        where = f" [{_name(result, f['device'])}]" if f["device"] else ""
        lines.append(f"[{f['severity'].upper():<7}]{where} {f['title']}")
        lines.append(f"          -> {f['fix']}")
    return "\n".join(lines)


def _name(result, ieee):
    for d in result.devices:
        if d.ieee == ieee:
            return d.name
    return ieee


def _ago(ts):
    if not ts:
        return "?"
    m = (time.time() - ts) / 60
    if m < 1:
        return "agora"
    if m < 60:
        return f"{m:.0f} min"
    if m < 48 * 60:
        return f"{m / 60:.0f} h"
    return f"{m / 1440:.0f} d"


def _findings(items) -> str:
    return "".join(
        f"<li><b style='color:{COLORS[f['severity']]}'>{html.escape(f['severity'])}</b> "
        f"{html.escape(f['title'])}<br><small>{html.escape(f['fix'])}</small></li>"
        for f in sorted(items, key=lambda f: SEVERITY_ORDER[f["severity"]])
    )


def to_html(result, scan_button: bool = False, status: str = "") -> str:
    s, c = result.summary, result.counts()
    e = html.escape
    rows = []
    for d in result.devices:
        lqi = "-" if d.lqi is None else str(d.lqi)
        lqi_color = "" if d.lqi is None or d.lqi >= 50 else f" style='color:{COLORS['média']};font-weight:bold'"
        kids = "" if d.children is None else f"<br><small>{d.children} filho{'' if d.children == 1 else 's'}</small>"
        avail = {"online": "online", "offline": "<b style='color:#b3261e'>offline</b>"}.get(d.availability or "", "-")
        bat = "" if d.battery is None else f"<br><small>bateria {d.battery:.0f}%</small>"
        rows.append(
            f"<tr><td><b>{e(d.name)}</b><br><small>{e(d.ieee)}</small></td>"
            f"<td>{e(TYPES.get(d.type, d.type))}{kids}</td>"
            f"<td>{e(d.vendor)}<br><small>{e(d.model)}</small></td>"
            f"<td{lqi_color}>{lqi}</td><td>{avail}<br><small>visto há {_ago(d.last_seen)}</small>{bat}</td>"
            f"<td style='color:{COLORS[d.risk]};font-weight:bold'>{d.risk}</td>"
            f"<td><ul>{_findings(d.findings) or '<li>Nenhum problema encontrado</li>'}</ul></td></tr>")
    chips = " ".join(f"<span class='chip' style='background:{COLORS[k]}'>{v} {k}</span>"
                     for k, v in c.items() if v) or "<span class='chip' style='background:#2f855a'>nenhum problema</span>"
    button = ("<form method='post' action='scan' style='display:inline'>"
              "<button>Auditar agora</button></form> <a href='report.json'>JSON</a>") if scan_button else ""
    return f"""<!doctype html><html lang="pt-BR"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Auditoria Zigbee</title>
<style>body{{font-family:system-ui,sans-serif;margin:24px;background:#fafafa;color:#222}}
table{{border-collapse:collapse;width:100%;background:#fff}}td,th{{border:1px solid #ddd;padding:8px;vertical-align:top;text-align:left}}
th{{background:#eee}}ul{{margin:0;padding-left:18px}}small{{color:#666}}
.chip{{color:#fff;border-radius:12px;padding:2px 10px;font-size:14px}}
button{{font-size:15px;padding:6px 14px;cursor:pointer}}.status{{color:#666;font-style:italic}}
.wrap{{overflow-x:auto}}</style>
<h1>Auditoria da rede Zigbee</h1>
<p>{button} <span class="status">{e(status)}</span></p>
<p>{e(s['finished'])} · Zigbee2MQTT {e(str(s['z2m_version']))} · coordenador {e(str(s['coordinator']))}
(firmware {e(str(s['coordinator_fw']))}) · canal {e(str(s['channel']))} · PAN {e(str(s['pan_id']))} ·
{s['devices']} dispositivos · mapa da rede: {e(str(s['networkmap']))}</p>
<p>{chips}</p>
<h2>Rede</h2>
<ul>{_findings(result.network) or '<li>Nenhum problema na configuração da rede</li>'}</ul>
<h2>Dispositivos</h2>
<div class="wrap"><table><tr><th>Nome</th><th>Tipo</th><th>Fabricante / modelo</th><th>LQI</th><th>Estado</th><th>Risco</th><th>Achados</th></tr>
{''.join(rows)}</table></div>
<p><small>Somente leitura: o auditor não altera a rede. Gerado em {datetime.now():%Y-%m-%d %H:%M}.</small></p></html>"""


def placeholder_html(status: str) -> str:
    return f"""<!doctype html><html lang="pt-BR"><meta charset="utf-8">
<meta http-equiv="refresh" content="10"><title>Auditoria Zigbee</title>
<body style="font-family:system-ui,sans-serif;margin:24px;background:#fafafa;color:#222">
<h1>Auditoria da rede Zigbee</h1><p>{html.escape(status)}</p>
<form method="post" action="scan"><button>Auditar agora</button></form></body></html>"""
