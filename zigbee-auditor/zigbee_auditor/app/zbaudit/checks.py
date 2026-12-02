"""Regras de auditoria sobre um Snapshot do Zigbee2MQTT."""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from datetime import datetime

SEVERITY_ORDER = {"crítica": 0, "alta": 1, "média": 2, "baixa": 3, "info": 4}

# Chave de rede que vinha no configuration.yaml de exemplo do Zigbee2MQTT 1.x.
DEFAULT_NETWORK_KEY = [1, 3, 5, 7, 9, 11, 13, 15, 0, 2, 4, 6, 8, 10, 12, 13]
DEFAULT_PAN_ID = 6754  # 0x1A62
DEFAULT_EXT_PAN_ID = [221] * 8
BEST_CHANNELS = (15, 20, 25, 26)


@dataclass
class Config:
    lqi_warning: int = 50
    lqi_critical: int = 25
    max_children: int = 20
    mains_offline_hours: float = 2
    battery_offline_hours: float = 25
    battery_low: int = 15
    wifi_channels: list = field(default_factory=list)
    known_devices: list = field(default_factory=list)

    @classmethod
    def from_options(cls, o: dict) -> "Config":
        c = cls()
        for k in c.__dict__:
            if k in o and o[k] is not None:
                setattr(c, k, o[k])
        c.known_devices = [str(x).strip().lower() for x in c.known_devices if str(x).strip()]
        c.wifi_channels = [int(x) for x in c.wifi_channels]
        return c


@dataclass
class DeviceRow:
    ieee: str
    name: str
    type: str
    vendor: str = "?"
    model: str = "?"
    power: str = "?"
    lqi: int | None = None
    last_seen: float | None = None
    availability: str | None = None
    children: int | None = None
    firmware: str = ""
    battery: float | None = None
    findings: list = field(default_factory=list)

    @property
    def risk(self) -> str:
        sevs = [f["severity"] for f in self.findings if f["severity"] != "info"]
        return min(sevs, key=SEVERITY_ORDER.get) if sevs else "ok"

    def to_dict(self) -> dict:
        d = dict(self.__dict__)
        d["risk"] = self.risk
        return d


@dataclass
class AuditResult:
    summary: dict
    network: list
    devices: list

    def all_findings(self) -> list:
        out = list(self.network)
        for d in self.devices:
            out.extend(d.findings)
        return sorted(out, key=lambda f: SEVERITY_ORDER[f["severity"]])

    def counts(self) -> dict:
        c = {k: 0 for k in SEVERITY_ORDER}
        for f in self.all_findings():
            c[f["severity"]] += 1
        return c

    def to_dict(self) -> dict:
        return {"summary": self.summary, "counts": self.counts(), "network": self.network,
                "devices": [d.to_dict() for d in self.devices]}


def _f(fid: str, severity: str, title: str, fix: str, device: str | None = None) -> dict:
    return {"id": fid, "severity": severity, "title": title, "fix": fix, "device": device}


def parse_time(v) -> float | None:
    """last_seen pode vir em epoch (ms) ou ISO 8601, conforme advanced.last_seen."""
    if v is None or v == "":
        return None
    if isinstance(v, (int, float)):
        return v / 1000 if v > 1e11 else float(v)
    try:
        dt = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
        return dt.timestamp()
    except ValueError:
        return None


def zigbee_mhz(ch: int) -> int:
    return 2405 + 5 * (ch - 11)


def wifi_mhz(ch: int) -> int:
    return 2484 if ch == 14 else 2407 + 5 * ch


def overlaps(zb: int, wifi: int) -> bool:
    # Wi-Fi ocupa ~20 MHz (±10) e o canal Zigbee ~2 MHz (±1).
    return abs(zigbee_mhz(zb) - wifi_mhz(wifi)) < 11


def weak_key(key: list) -> str | None:
    if key == DEFAULT_NETWORK_KEY:
        return "default"
    if len(set(key)) <= 2:
        return "repetida"
    diffs = {(b - a) % 256 for a, b in zip(key, key[1:])}
    if len(diffs) == 1:
        return "sequencial"
    return None


# ---------------------------------------------------------------------------
def network_checks(snap, cfg: Config) -> tuple[list, dict]:
    info = snap.info or {}
    conf = info.get("config") or {}
    adv = conf.get("advanced") or {}
    net = info.get("network") or {}
    coord = info.get("coordinator") or {}
    out: list = []

    channel = net.get("channel") or adv.get("channel")
    pan_id = net.get("pan_id") if net.get("pan_id") is not None else adv.get("pan_id")
    summary = {
        "z2m_version": info.get("version", "?"),
        "coordinator": coord.get("type", "?"),
        "coordinator_fw": _coord_fw(coord),
        "channel": channel,
        "pan_id": pan_id,
        "broker": snap.broker,
        "base_topic": snap.base_topic,
        "devices": sum(1 for d in snap.devices if d.get("type") != "Coordinator"),
        "networkmap": "ok" if snap.networkmap else (snap.networkmap_error or "não pedido"),
        "finished": datetime.fromtimestamp(snap.finished or time.time()).strftime("%Y-%m-%d %H:%M:%S"),
    }

    # 1. Pareamento aberto
    pj = info.get("permit_join")
    if pj:
        timeout = info.get("permit_join_timeout") or info.get("permit_join_end")
        sev = "alta" if timeout else "crítica"
        extra = "" if timeout else " sem prazo para fechar"
        out.append(_f("permit_join", sev, f"Rede aberta para pareamento (permit_join ligado{extra})",
                      "Feche o pareamento no Zigbee2MQTT (botão 'Desabilitar entrada') e só abra "
                      "por poucos minutos ao adicionar um dispositivo. Qualquer aparelho Zigbee "
                      "por perto consegue entrar e receber a chave da rede enquanto ele estiver aberto."))
    elif conf.get("permit_join") is True:
        out.append(_f("permit_join_cfg", "alta", "permit_join: true no configuration.yaml",
                      "Remova 'permit_join: true' do configuration.yaml para a rede não abrir sozinha ao reiniciar."))

    # 2. Chave de rede
    key = adv.get("network_key")
    if isinstance(key, list) and len(key) == 16:
        kind = weak_key(key)
        if kind == "default":
            out.append(_f("network_key_default", "crítica",
                          "Chave de rede é a chave de exemplo pública do Zigbee2MQTT",
                          "Troque para 'network_key: GENERATE' e refaça o pareamento de todos os "
                          "dispositivos. Com a chave pública, qualquer sniffer decifra o tráfego da rede."))
        elif kind:
            out.append(_f("network_key_weak", "alta", f"Chave de rede fraca ({kind})",
                          "Troque para 'network_key: GENERATE' (chave aleatória) e refaça o pareamento."))
    elif key in (None, "", "GENERATE"):
        if key is None:
            out.append(_f("network_key_unknown", "info",
                          "A chave de rede não aparece no bridge/info; não deu para checar se é a padrão",
                          "Confira no configuration.yaml que advanced.network_key não é "
                          "[1, 3, 5, 7, 9, 11, 13, 15, 0, 2, 4, 6, 8, 10, 12, 13]."))

    # 3. PAN ID padrão (sinal de configuração de exemplo)
    ext = net.get("extended_pan_id") or adv.get("ext_pan_id")
    if pan_id == DEFAULT_PAN_ID or ext in (DEFAULT_EXT_PAN_ID, "0xdddddddddddddddd"):
        out.append(_f("pan_default", "baixa", "PAN ID / Extended PAN ID são os valores padrão de exemplo",
                      "Não é uma falha por si só, mas indica configuração de exemplo e facilita colisão "
                      "com redes vizinhas. Use 'GENERATE' ao recriar a rede."))

    # 4. Canal x Wi-Fi
    if isinstance(channel, int):
        if cfg.wifi_channels:
            clash = [w for w in cfg.wifi_channels if overlaps(channel, w)]
            if clash:
                free = [c for c in range(11, 27) if not any(overlaps(c, w) for w in cfg.wifi_channels)]
                out.append(_f("channel_wifi", "média",
                              f"Canal Zigbee {channel} se sobrepõe ao Wi-Fi no canal {', '.join(map(str, clash))}",
                              f"Mude o Wi-Fi de canal (mais fácil) ou o Zigbee para um destes: "
                              f"{', '.join(map(str, free)) or 'nenhum livre'}. Trocar o canal Zigbee "
                              f"pode exigir reparear dispositivos."))
        elif channel not in BEST_CHANNELS:
            out.append(_f("channel_generic", "info",
                          f"Canal Zigbee {channel} se sobrepõe a um dos canais Wi-Fi comuns (1, 6 ou 11)",
                          "Informe os canais do seu Wi-Fi em 'wifi_channels' para uma checagem exata. "
                          "Os canais Zigbee que menos colidem são 15, 20 e 25."))
        if channel == 26:
            out.append(_f("channel_26", "info", "Canal 26: alguns dispositivos transmitem com potência reduzida ou não o suportam",
                          "Se algum dispositivo não parear, considere o canal 25 ou 20."))

    # 5. Firmware do coordenador e versão do Z2M
    old = _coord_old(coord)
    if old:
        out.append(_f("coord_fw", "baixa", f"Firmware do coordenador antigo ({old})",
                      "Atualize o firmware do dongle (versões novas corrigem falhas de estabilidade e de segurança)."))
    ver = str(info.get("version", ""))
    if ver[:1].isdigit() and int(ver.split(".")[0]) < 2:
        out.append(_f("z2m_old", "baixa", f"Zigbee2MQTT {ver} (série 1.x, sem suporte)",
                      "Atualize o add-on do Zigbee2MQTT para a versão 2.x."))

    # 6. OTA
    ota = conf.get("ota") or {}
    if ota.get("disable_automatic_update_check") or ota.get("update_check_interval") == 0:
        out.append(_f("ota_check_off", "baixa", "Verificação automática de firmware (OTA) desligada",
                      "Ative a checagem de OTA para ver quando há atualização de firmware dos dispositivos."))

    # 7. MQTT anônimo
    if snap.anonymous:
        out.append(_f("mqtt_anonymous", "alta", "O broker MQTT aceitou conexão sem usuário e senha",
                      "Qualquer aparelho na rede local pode ler e comandar o Zigbee2MQTT (e abrir o "
                      "pareamento) pelo MQTT. Ative autenticação no broker (no add-on Mosquitto, "
                      "não use anonymous: true)."))

    # 8. Mapa da rede
    if snap.networkmap_error:
        out.append(_f("networkmap_failed", "info", f"Mapa da rede não obtido: {snap.networkmap_error}",
                      "Sem o mapa, LQI e routers sobrecarregados são estimados só pelas mensagens recebidas."))
    return out, summary


def _coord_fw(coord: dict) -> str:
    meta = coord.get("meta") or {}
    rev = meta.get("revision")
    if isinstance(rev, (int, str)) and str(rev):
        return str(rev)
    if "major" in meta:
        return f"{meta.get('major')}.{meta.get('minor')}.{meta.get('patch', 0)}"
    return "?"


def _coord_old(coord: dict) -> str | None:
    t = str(coord.get("type", "")).lower()
    meta = coord.get("meta") or {}
    rev = meta.get("revision")
    if "zstack" in t and str(rev).isdigit() and 20000000 < int(rev) < 20230507:
        return f"Z-Stack {rev}; o atual é 20240710 ou mais novo"
    if ("ember" in t or "ezsp" in t) and isinstance(meta.get("major"), int):
        if (meta["major"], meta.get("minor", 0)) < (7, 4):
            return f"EmberZNet {meta['major']}.{meta.get('minor')}; use 7.4 ou mais novo"
    return None


# ---------------------------------------------------------------------------
def _map_index(netmap: dict | None):
    lqi: dict[str, int] = {}
    children: dict[str, int] = {}
    failed: dict[str, list] = {}
    in_map: set[str] = set()
    last_seen: dict[str, float] = {}
    if not netmap:
        return lqi, children, failed, in_map, last_seen
    for n in netmap.get("nodes", []):
        ieee = str(n.get("ieeeAddr", "")).lower()
        in_map.add(ieee)
        if n.get("failed"):
            failed[ieee] = n["failed"]
        ls = parse_time(n.get("lastSeen"))
        if ls:
            last_seen[ieee] = ls
    for link in netmap.get("links", []):
        src = str((link.get("source") or {}).get("ieeeAddr") or link.get("sourceIeeeAddr", "")).lower()
        dst = str((link.get("target") or {}).get("ieeeAddr") or link.get("targetIeeeAddr", "")).lower()
        q = link.get("lqi", link.get("linkquality"))
        if isinstance(q, int):
            for x in (src, dst):
                lqi[x] = max(lqi.get(x, 0), q)
        if link.get("relationship") == 1:  # vizinho (source) é filho do dono da tabela (target)
            children[dst] = children.get(dst, 0) + 1
    return lqi, children, failed, in_map, last_seen


def device_checks(snap, cfg: Config, previously_seen: set | None = None) -> list:
    lqi_map, children, failed, in_map, map_seen = _map_index(snap.networkmap)
    now = snap.finished or time.time()
    rows = []
    n_routers = sum(1 for d in snap.devices if d.get("type") == "Router")
    n_end = sum(1 for d in snap.devices if d.get("type") == "EndDevice")

    for d in snap.devices:
        ieee = str(d.get("ieee_address", "")).lower()
        name = d.get("friendly_name") or ieee
        dtype = d.get("type", "?")
        definition = d.get("definition") or {}
        state = snap.states.get(name, {})
        row = DeviceRow(
            ieee=ieee, name=name, type=dtype,
            vendor=definition.get("vendor") or d.get("manufacturer") or "?",
            model=definition.get("model") or d.get("model_id") or "?",
            power=d.get("power_source") or "?",
            firmware=d.get("software_build_id") or d.get("date_code") or "",
        )
        add = lambda fid, sev, title, fix: row.findings.append(_f(f"{fid}:{ieee}", sev, title, fix, ieee))

        if dtype == "Coordinator":
            row.children = children.get(ieee)
            if row.children is not None and row.children > cfg.max_children:
                add("overloaded", "média", f"Coordenador com {row.children} filhos diretos",
                    "Adicione routers (tomadas ou lâmpadas ligadas na energia) para dividir a carga.")
            if n_end > 10 and n_routers == 0:
                add("no_routers", "média", f"{n_end} dispositivos de bateria e nenhum router na rede",
                    "Sem routers, todo o tráfego depende do alcance do coordenador. Adicione routers espalhados pela casa.")
            rows.append(row)
            continue

        # Dispositivo desconhecido / não autorizado / novo
        if d.get("disabled"):
            add("disabled", "info", "Dispositivo desativado no Zigbee2MQTT",
                "Se não usa mais, remova-o da rede.")
        interview = d.get("interview_state")
        if interview is None and "interview_completed" in d:
            interview = "SUCCESSFUL" if d["interview_completed"] else (
                "IN_PROGRESS" if d.get("interviewing") else "FAILED")
        if interview == "FAILED":
            add("interview", "média", "Entrevista (interview) do dispositivo falhou",
                "Reconfigure ou repareie o dispositivo. Se você não o reconhece, remova-o e bloqueie.")
        if not d.get("supported", bool(definition)) or not definition:
            add("unsupported", "média", "Dispositivo não reconhecido pelo Zigbee2MQTT",
                "Confirme que o aparelho é seu. Se não for, remova-o (Remover + Forçar) e feche o pareamento.")
        if cfg.known_devices and ieee not in cfg.known_devices:
            add("unknown", "alta", "Dispositivo fora da lista de dispositivos conhecidos",
                "Se for seu, adicione o IEEE em 'known_devices'. Se não for, remova-o e verifique se o pareamento ficou aberto.")
        if previously_seen and ieee not in previously_seen:
            add("new", "média", "Dispositivo novo desde a última auditoria",
                "Confirme que foi você quem o adicionou.")

        # Sinal
        lqi = lqi_map.get(ieee)
        if lqi is None and isinstance(state.get("linkquality"), int):
            lqi = state["linkquality"]
        row.lqi = lqi
        if lqi is not None:
            if lqi < cfg.lqi_critical:
                add("lqi", "média", f"Sinal muito fraco (LQI {lqi})",
                    "Aproxime o dispositivo de um router ou adicione um router entre ele e o coordenador.")
            elif lqi < cfg.lqi_warning:
                add("lqi", "baixa", f"Sinal fraco (LQI {lqi})",
                    "Considere um router mais perto. LQI baixo causa perda de comandos e consumo extra de bateria.")

        # Routers sobrecarregados / sem resposta
        if dtype == "Router":
            row.children = children.get(ieee, 0) if snap.networkmap else None
            if row.children and row.children > cfg.max_children:
                add("overloaded", "média", f"Router com {row.children} filhos diretos",
                    "Distribua a carga com outros routers; alguns modelos ficam instáveis com muitos filhos.")
            if ieee in failed:
                add("map_failed", "baixa", "Router não respondeu à leitura do mapa da rede",
                    "Pode estar offline, sobrecarregado ou com firmware ruim. Verifique a energia e o firmware.")
        if snap.networkmap and ieee not in in_map and not d.get("disabled"):
            add("not_in_map", "baixa", "Dispositivo não aparece no mapa da rede",
                "Provavelmente está sem energia/bateria ou saiu da rede.")

        # Disponibilidade
        avail = snap.availability.get(name)
        row.availability = avail
        if avail == "offline":
            add("offline", "média", "Dispositivo offline",
                "Verifique energia/bateria. Se continuar offline, repareie.")
        seen = map_seen.get(ieee) or parse_time(state.get("last_seen")) or parse_time(d.get("last_seen"))
        row.last_seen = seen
        if seen and avail != "offline":
            hours = (now - seen) / 3600
            limit = cfg.battery_offline_hours if row.power == "Battery" else cfg.mains_offline_hours
            if hours > limit:
                add("stale", "baixa", f"Sem notícias há {hours:.0f} h",
                    "Pode estar sem bateria ou fora de alcance.")

        # Bateria
        bat = state.get("battery")
        if isinstance(bat, (int, float)):
            row.battery = bat
            if bat < cfg.battery_low:
                add("battery", "baixa", f"Bateria baixa ({bat:.0f}%)", "Troque a bateria.")

        # Firmware / OTA
        upd = state.get("update") if isinstance(state.get("update"), dict) else {}
        if upd.get("state") == "available" or state.get("update_available") is True:
            iv, lv = upd.get("installed_version"), upd.get("latest_version")
            vers = f" ({iv} → {lv})" if iv and lv else ""
            add("ota", "média", f"Atualização de firmware disponível{vers}",
                "Atualize pelo Zigbee2MQTT (aba OTA). Firmwares novos corrigem falhas, inclusive de segurança.")
        rows.append(row)

    rows.sort(key=lambda r: (SEVERITY_ORDER.get(r.risk, 9), r.type != "Coordinator", r.name.lower()))
    return rows


def audit(snap, cfg: Config | None = None, previously_seen: set | None = None) -> AuditResult:
    cfg = cfg or Config()
    network, summary = network_checks(snap, cfg)
    devices = device_checks(snap, cfg, previously_seen)
    network.sort(key=lambda f: SEVERITY_ORDER[f["severity"]])
    return AuditResult(summary=summary, network=network, devices=devices)
