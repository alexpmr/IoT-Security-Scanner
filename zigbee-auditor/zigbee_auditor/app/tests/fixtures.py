"""Dados no formato que o Zigbee2MQTT 2.x publica."""
import copy
import time

NOW_MS = int(time.time() * 1000)
COORD = "0x00124b0029a1b2c3"
PLUG = "0xa4c138aabbcc0001"       # router (tomada)
BULB = "0x001788010d0e0f10"       # router (lâmpada) com firmware antigo
SENSOR = "0x00158d0001020304"     # sensor de porta, bateria, sinal fraco
GHOST = "0x0000deadbeef0001"      # dispositivo desconhecido

INFO = {
    "version": "2.1.3",
    "coordinator": {"type": "zStack3x0", "ieee_address": COORD,
                    "meta": {"revision": 20210708, "transportrev": 2, "product": 1}},
    "network": {"channel": 11, "pan_id": 6754, "extended_pan_id": [221] * 8},
    "permit_join": True, "permit_join_end": NOW_MS + 200000,
    "config": {"advanced": {"network_key": [1, 3, 5, 7, 9, 11, 13, 15, 0, 2, 4, 6, 8, 10, 12, 13],
                            "pan_id": 6754, "channel": 11},
               "ota": {"disable_automatic_update_check": False}},
}


def dev(ieee, name, dtype, vendor=None, model=None, power="Mains (single phase)", supported=True):
    d = {"ieee_address": ieee, "friendly_name": name, "type": dtype, "network_address": 1234,
         "supported": supported, "disabled": False, "interview_state": "SUCCESSFUL",
         "power_source": power, "manufacturer": vendor, "model_id": model}
    d["definition"] = {"vendor": vendor, "model": model, "description": ""} if supported else None
    return d


DEVICES = [
    {"ieee_address": COORD, "friendly_name": "Coordinator", "type": "Coordinator",
     "supported": True, "disabled": False, "interview_state": "SUCCESSFUL", "definition": None},
    dev(PLUG, "sala/tomada", "Router", "Tuya", "TS011F_plug_1"),
    dev(BULB, "quarto/lampada", "Router", "Philips", "9290022166"),
    dev(SENSOR, "porta_entrada", "EndDevice", "Aqara", "MCCGQ11LM", power="Battery"),
    dev(GHOST, "0x0000deadbeef0001", "EndDevice", supported=False, power="Battery"),
]


def link(src, dst, lqi, rel):
    return {"source": {"ieeeAddr": src, "networkAddress": 1}, "target": {"ieeeAddr": dst, "networkAddress": 0},
            "lqi": lqi, "linkquality": lqi, "depth": 1, "relationship": rel, "routes": []}


NETWORKMAP = {
    "nodes": [
        {"ieeeAddr": COORD, "type": "Coordinator", "lastSeen": None},
        {"ieeeAddr": PLUG, "type": "Router", "lastSeen": NOW_MS - 60000},
        {"ieeeAddr": BULB, "type": "Router", "lastSeen": NOW_MS - 60000, "failed": ["lqi"]},
        {"ieeeAddr": SENSOR, "type": "EndDevice", "lastSeen": NOW_MS - 3600 * 1000},
    ],
    "links": [
        link(PLUG, COORD, 180, 2), link(BULB, COORD, 120, 2),
        link(SENSOR, PLUG, 18, 1),
    ],
}

STATES = {
    "quarto/lampada": {"state": "ON", "linkquality": 120,
                       "update": {"state": "available", "installed_version": 16786434, "latest_version": 33569561}},
    "porta_entrada": {"contact": True, "battery": 9, "linkquality": 18},
}

RETAINED = {
    "bridge/info": INFO, "bridge/devices": DEVICES, "bridge/state": {"state": "online"},
    "sala/tomada/availability": {"state": "online"},
    "quarto/lampada/availability": {"state": "online"},
    "porta_entrada/availability": {"state": "online"},
    "0x0000deadbeef0001/availability": {"state": "offline"},
}


def healthy_info():
    i = copy.deepcopy(INFO)
    i["permit_join"] = False
    i["network"] = {"channel": 25, "pan_id": 41234, "extended_pan_id": [17, 34, 51, 68, 85, 102, 119, 136]}
    i["config"]["advanced"] = {"network_key": [122, 9, 201, 44, 87, 3, 250, 18, 66, 141, 7, 199, 31, 90, 172, 5]}
    i["coordinator"]["meta"]["revision"] = 20240710
    return i
