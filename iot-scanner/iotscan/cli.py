"""Linha de comando: python -m iotscan [opções]"""
from __future__ import annotations

import argparse
import sys
import webbrowser
from datetime import datetime
from pathlib import Path

from . import __version__, creds, discovery, ports, report
from .oui import VendorLookup, load_oui_file

AVISO = """\
AVISO: a verificação de credenciais padrão tenta fazer login nos dispositivos
abaixo. Faça isso somente em equipamentos seus ou com autorização do dono.
Hosts autorizados: {hosts}
Digite SIM para continuar: """


def parse_args(argv=None):
    ap = argparse.ArgumentParser(
        prog="iotscan",
        description="Scanner defensivo de dispositivos IoT na sua rede local.",
    )
    ap.add_argument("-n", "--network", help="Faixa privada, ex. 192.168.0.0/24 (padrão: detectada)")
    ap.add_argument("--hosts", nargs="+", help="Pula a descoberta e examina só estes IPs")
    ap.add_argument("--ports", help="Lista de portas, ex. 23,80,554 (padrão: portas IoT)")
    ap.add_argument("--timeout", type=float, default=0.4, help="Timeout da varredura (s)")
    ap.add_argument("--no-multicast", action="store_true", help="Não usar SSDP/mDNS")
    ap.add_argument("--no-banners", action="store_true", help="Não ler banners dos serviços")
    ap.add_argument("--oui-file", help="Arquivo oui.txt do IEEE para identificar mais fabricantes")
    ap.add_argument("--check-creds", action="store_true",
                    help="Testar credenciais padrão (exige --authorized)")
    ap.add_argument("--authorized", nargs="+", default=[],
                    help="IPs/CIDRs que você autoriza para o teste de credenciais")
    ap.add_argument("--yes", action="store_true", help="Não pedir confirmação interativa")
    ap.add_argument("--json", metavar="ARQ", help="Salvar relatório JSON")
    ap.add_argument("--html", metavar="ARQ", help="Salvar relatório HTML")
    ap.add_argument("--report-dir", metavar="PASTA",
                    help="Salvar HTML e JSON com data/hora no nome nesta pasta")
    ap.add_argument("--open", action="store_true", help="Abrir o relatório HTML no navegador")
    ap.add_argument("--ask-authorized", action="store_true",
                    help="Perguntar no terminal quais IPs autorizar (usado pelo .bat)")
    ap.add_argument("--version", action="version", version=f"iotscan {__version__}")
    return ap.parse_args(argv)


def main(argv=None) -> int:
    for stream in (sys.stdout, sys.stderr):  # evita erro de acento em consoles antigos
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    args = parse_args(argv)
    log = lambda m: print(m, file=sys.stderr)

    if args.ask_authorized and not args.authorized:
        try:
            typed = input("IPs ou faixas que você autoriza para o teste de senhas "
                          "(separados por espaço, ex. 192.168.0.40 192.168.0.64/28): ")
        except EOFError:
            typed = ""
        args.authorized = typed.replace(",", " ").split()
        args.check_creds = True

    if args.check_creds and not args.authorized:
        log("Erro: --check-creds exige --authorized com os IPs/CIDRs que você autoriza.")
        return 2

    try:
        for h in args.hosts or []:
            discovery.ensure_private(h + "/32")
        net = None if args.hosts else discovery.ensure_private(
            args.network or discovery.guess_local_network())
    except ValueError as e:
        log(f"Erro: {e}")
        return 2

    started = report.now()
    if args.hosts:
        devices = {h: discovery.Device(ip=h, sources={"manual"}) for h in args.hosts}
        for ip, mac in discovery.read_arp_table().items():
            if ip in devices:
                devices[ip].mac = mac
    else:
        devices = discovery.discover(str(net), timeout=args.timeout,
                                     multicast=not args.no_multicast, log=log)
    log(f"[*] {len(devices)} dispositivo(s) encontrado(s).")

    vendors = VendorLookup(load_oui_file(args.oui_file) if args.oui_file else None)
    port_list = [int(p) for p in args.ports.split(",")] if args.ports else None

    for d in devices.values():
        d.vendor = vendors.lookup(d.mac)
        log(f"[*] Portas em {d.ip}...")
        d.open_ports = ports.scan_host(d.ip, port_list, banners=not args.no_banners)
        d.device_type = ports.guess_device_type(d.vendor, d.open_ports, d.upnp, d.mdns_services)

    if args.check_creds:
        targets = [d for d in devices.values()
                   if creds.is_authorized(d.ip, args.authorized) and d.open_ports]
        skipped = [d.ip for d in devices.values()
                   if not creds.is_authorized(d.ip, args.authorized)]
        if skipped:
            log(f"[i] Fora da autorização (sem teste de login): {', '.join(skipped)}")
        if targets:
            ok = args.yes or (sys.stdin.isatty() and
                              input(AVISO.format(hosts=", ".join(d.ip for d in targets)))
                              .strip().upper() == "SIM")
            if not ok:
                log("[i] Verificação de credenciais cancelada.")
            else:
                for d in targets:
                    log(f"[*] Credenciais padrão em {d.ip}...")
                    d.findings.extend(creds.audit_device(d, log=log))

    for d in devices.values():
        report.build_findings(d)

    meta = {"network": ", ".join(args.hosts) if args.hosts else str(net), "started": started, "finished": report.now(),
            "creds_checked": bool(args.check_creds), "version": __version__}
    ordered = list(devices.values())
    report.print_table(ordered)
    if args.report_dir:
        folder = Path(args.report_dir)
        folder.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        args.html = args.html or str(folder / f"relatorio-{stamp}.html")
        args.json = args.json or str(folder / f"relatorio-{stamp}.json")
    if args.json:
        Path(args.json).write_text(report.to_json(ordered, meta), encoding="utf-8")
        log(f"[*] JSON salvo em {args.json}")
    if args.html:
        Path(args.html).write_text(report.to_html(ordered, meta), encoding="utf-8")
        log(f"[*] HTML salvo em {args.html}")
        if args.open:
            webbrowser.open(Path(args.html).resolve().as_uri())
    return 0
