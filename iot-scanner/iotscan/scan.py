"""Orquestração da varredura, usada pela linha de comando e pela interface gráfica."""
from __future__ import annotations

from datetime import datetime
from pathlib import Path

from . import __version__, creds, discovery, ports, report
from .oui import VendorLookup, load_oui_file


def resolve_network(network: str | None, hosts: list[str] | None):
    """Valida as entradas (só faixas privadas). Levanta ValueError com mensagem amigável."""
    for h in hosts or []:
        discovery.ensure_private(h + "/32")
    if hosts:
        return None
    return discovery.ensure_private(network or discovery.guess_local_network())


def run_scan(network: str | None = None, hosts: list[str] | None = None,
             port_list: list[int] | None = None, timeout: float = 0.4,
             multicast: bool = True, banners: bool = True, oui_file: str | None = None,
             check_creds: bool = False, authorized: list[str] | None = None,
             confirm=None, log=print):
    """Descobre dispositivos, examina portas e, se pedido, testa senhas de fábrica.

    `confirm(lista_de_ips) -> bool` é chamado antes de qualquer tentativa de login;
    sem ele (ou se devolver False) nenhuma senha é testada.
    Devolve (dispositivos, meta).
    """
    authorized = authorized or []
    if check_creds and not authorized:
        raise ValueError("O teste de senhas exige a lista de IPs/faixas autorizados.")
    net = resolve_network(network, hosts)

    started = report.now()
    if hosts:
        devices = {h: discovery.Device(ip=h, sources={"manual"}) for h in hosts}
        for ip, mac in discovery.read_arp_table().items():
            if ip in devices:
                devices[ip].mac = mac
    else:
        devices = discovery.discover(str(net), timeout=timeout, multicast=multicast, log=log)
    log(f"[*] {len(devices)} dispositivo(s) encontrado(s).")

    vendors = VendorLookup(load_oui_file(oui_file) if oui_file else None)
    for d in devices.values():
        d.vendor = vendors.lookup(d.mac)
        log(f"[*] Portas em {d.ip}...")
        d.open_ports = ports.scan_host(d.ip, port_list, banners=banners)
        d.device_type = ports.guess_device_type(d.vendor, d.open_ports, d.upnp, d.mdns_services)

    creds_done = False
    if check_creds:
        targets = [d for d in devices.values()
                   if creds.is_authorized(d.ip, authorized) and d.open_ports]
        skipped = [d.ip for d in devices.values() if not creds.is_authorized(d.ip, authorized)]
        if skipped:
            log(f"[i] Fora da autorização (sem teste de login): {', '.join(skipped)}")
        if not targets:
            log("[i] Nenhum dispositivo autorizado com serviço para testar senha.")
        elif confirm is None or not confirm([d.ip for d in targets]):
            log("[i] Verificação de credenciais cancelada.")
        else:
            creds_done = True
            for d in targets:
                log(f"[*] Credenciais padrão em {d.ip}...")
                d.findings.extend(creds.audit_device(d, log=log))

    for d in devices.values():
        report.build_findings(d)

    meta = {"network": ", ".join(hosts) if hosts else str(net), "started": started,
            "finished": report.now(), "creds_checked": creds_done, "version": __version__}
    return list(devices.values()), meta


def save_reports(devices, meta, folder) -> tuple[Path, Path]:
    """Salva relatorio-AAAAMMDD-HHMMSS.html e .json na pasta. Devolve (html, json)."""
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    html_path = folder / f"relatorio-{stamp}.html"
    json_path = folder / f"relatorio-{stamp}.json"
    html_path.write_text(report.to_html(devices, meta), encoding="utf-8")
    json_path.write_text(report.to_json(devices, meta), encoding="utf-8")
    return html_path, json_path
