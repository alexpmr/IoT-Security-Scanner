"""Integração com o Home Assistant via API do Supervisor."""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

SUPERVISOR = "http://supervisor"


def _token() -> str | None:
    return os.environ.get("SUPERVISOR_TOKEN")


def _call(method: str, path: str, body: dict | None = None, timeout: float = 10):
    req = urllib.request.Request(
        SUPERVISOR + path, method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Authorization": f"Bearer {_token()}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        raw = r.read()
    return json.loads(raw) if raw else None


def available() -> bool:
    return bool(_token())


def mqtt_service() -> tuple[dict | None, str]:
    """Credenciais do broker MQTT do HA (add-on Mosquitto). Retorna (dados, motivo da falha)."""
    if not _token():
        return None, "sem SUPERVISOR_TOKEN"
    try:
        data = (_call("GET", "/services/mqtt") or {}).get("data")
        return (data, "") if data and data.get("host") else (None, "nenhum add-on fornece o serviço MQTT")
    except urllib.error.HTTPError as e:
        try:
            msg = json.loads(e.read()).get("message") or e.reason
        except Exception:  # noqa: BLE001
            msg = e.reason
        return None, f"Supervisor respondeu {e.code}: {msg}"
    except Exception as e:  # noqa: BLE001
        return None, f"erro ao consultar o Supervisor: {e}"


def set_sensor(result) -> None:
    c = result.counts()
    total = sum(v for k, v in c.items() if k != "info")
    worst = next((k for k in ("crítica", "alta", "média", "baixa") if c[k]), "ok")
    attrs = {
        "friendly_name": "Auditoria Zigbee: problemas",
        "icon": "mdi:zigbee",
        "unit_of_measurement": "problemas",
        "pior_severidade": worst,
        **{f"severidade_{k}": v for k, v in c.items()},
        "dispositivos": result.summary["devices"],
        "canal": result.summary["channel"],
        "ultima_auditoria": result.summary["finished"],
        "principais": [f"[{f['severity']}] {f['title']}" for f in result.all_findings()[:10]
                       if f["severity"] != "info"],
    }
    _call("POST", "/core/api/states/sensor.auditoria_zigbee_problemas",
          {"state": total, "attributes": attrs})


def notify(title: str, message: str, notification_id: str = "zigbee_auditor") -> None:
    _call("POST", "/core/api/services/persistent_notification/create",
          {"title": title, "message": message, "notification_id": notification_id})
