"""Linha de comando: python -m iotscan [opções]"""
from __future__ import annotations

import argparse
import sys
import webbrowser
from datetime import datetime
from pathlib import Path

from . import __version__, report, scan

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

    def confirm(ips):
        return args.yes or (sys.stdin.isatty() and
                            input(AVISO.format(hosts=", ".join(ips))).strip().upper() == "SIM")

    try:
        ordered, meta = scan.run_scan(
            network=args.network, hosts=args.hosts,
            port_list=[int(p) for p in args.ports.split(",")] if args.ports else None,
            timeout=args.timeout, multicast=not args.no_multicast,
            banners=not args.no_banners, oui_file=args.oui_file,
            check_creds=args.check_creds, authorized=args.authorized,
            confirm=confirm, log=log)
    except ValueError as e:
        log(f"Erro: {e}")
        return 2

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
