"""Interface gráfica (tkinter, da biblioteca padrão): python -m iotscan.gui

Mesmas travas da linha de comando: só faixas privadas (máx. /20), teste de senhas
só nos IPs/faixas autorizados e só depois de confirmação explícita na tela.
"""
from __future__ import annotations

import ipaddress
import os
import queue
import sys
import threading
import webbrowser
from pathlib import Path

import tkinter as tk
from tkinter import messagebox, ttk

from . import __version__, discovery, scan
from .ports import SEVERITY_ORDER
from .report import risk_level

TITLE = "iotscan - Scanner de segurança IoT"
RISK_COLORS = {"crítica": "#f8d7d4", "alta": "#fde2cc", "média": "#fbf0c4",
               "baixa": "#dbe8f7", "ok": "#dcf1e2", "info": "#eeeeee"}
RISK_LABELS = {"crítica": "CRÍTICO", "alta": "ALTO", "média": "MÉDIO",
               "baixa": "BAIXO", "ok": "OK", "info": "INFO"}
CONFIRM_TEXT = ("Vou tentar entrar nestes dispositivos com senhas de fábrica "
                "(no máximo 8 tentativas por serviço):\n\n{hosts}\n\n"
                "Faça isso somente em equipamentos seus ou com autorização do dono.\n\n"
                "Esses equipamentos são seus (ou você tem autorização)?")


def reports_dir() -> Path:
    """Pasta 'relatorios' ao lado do .exe; se não der para escrever lá, na pasta do usuário."""
    base = Path(sys.executable).parent if getattr(sys, "frozen", False) else Path.cwd()
    for folder in (base / "relatorios", Path.home() / "iotscan-relatorios"):
        try:
            folder.mkdir(parents=True, exist_ok=True)
            probe = folder / ".teste"
            probe.write_text("ok")
            probe.unlink()
            return folder
        except OSError:
            continue
    return Path.home()


def open_path(path: Path) -> None:
    if os.name == "nt":
        os.startfile(str(path))  # noqa: S606 - abre no programa padrão do Windows
    else:
        webbrowser.open(path.resolve().as_uri())


def parse_authorized(text: str) -> list[str]:
    """Valida a lista de IPs/faixas digitada. Levanta ValueError com mensagem amigável."""
    items = text.replace(",", " ").replace(";", " ").split()
    for item in items:
        try:
            net = ipaddress.ip_network(item, strict=False)
        except ValueError:
            raise ValueError(f"'{item}' não é um IP ou faixa válida (ex. 192.168.0.40 "
                             "ou 192.168.0.64/28).") from None
        if not net.is_private:
            raise ValueError(f"{item} não é um endereço da rede local.")
    return items


def summarize(devices) -> str:
    counts: dict[str, int] = {}
    for d in devices:
        r = risk_level(d)
        counts[r] = counts.get(r, 0) + 1
    parts = [f"{counts[r]} {RISK_LABELS[r].lower()}"
             for r in sorted(counts, key=lambda r: SEVERITY_ORDER.get(r, 9))]
    total = len(devices)
    return f"{total} dispositivo{'s' if total != 1 else ''}" + (f": {', '.join(parts)}" if parts else "")


class App:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.events: queue.Queue = queue.Queue()
        self.devices: list = []
        self.by_iid: dict[str, object] = {}
        self.last_html: Path | None = None
        self.running = False

        root.title(TITLE)
        root.geometry("1040x700")
        root.minsize(820, 540)
        self._build()
        self.root.after(100, self._poll)

    # ------------------------------------------------------------------ tela
    def _build(self) -> None:
        style = ttk.Style(self.root)
        style.configure("Big.TButton", font=("Segoe UI", 11, "bold"), padding=(18, 8))
        style.configure("Head.TLabel", font=("Segoe UI", 15, "bold"))
        style.configure("Treeview", rowheight=26)

        top = ttk.Frame(self.root, padding=(14, 12, 14, 6))
        top.pack(fill="x")
        ttk.Label(top, text="Scanner de segurança IoT", style="Head.TLabel").grid(
            row=0, column=0, columnspan=3, sticky="w")
        ttk.Button(top, text="♥ Apoie o projeto", command=self.open_support).grid(
            row=0, column=3, sticky="e")
        ttk.Label(top, text="Encontra os aparelhos da sua rede e aponta serviços inseguros "
                            "e senhas de fábrica.").grid(row=1, column=0, columnspan=4,
                                                         sticky="w", pady=(0, 10))

        ttk.Label(top, text="Rede:").grid(row=2, column=0, sticky="w")
        self.network = tk.StringVar(value=self._guess_network())
        ttk.Entry(top, textvariable=self.network, width=22).grid(row=2, column=1, sticky="w",
                                                                 padx=(6, 12))
        self.scan_btn = ttk.Button(top, text="Escanear", style="Big.TButton", command=self.start)
        self.scan_btn.grid(row=2, column=3, rowspan=2, sticky="e")
        top.columnconfigure(2, weight=1)

        self.check = tk.BooleanVar(value=False)
        ttk.Checkbutton(top, text="Também testar senhas de fábrica nestes IPs:",
                        variable=self.check, command=self._toggle_creds).grid(
            row=3, column=0, columnspan=2, sticky="w", pady=(8, 0))
        self.authorized = tk.StringVar()
        self.auth_entry = ttk.Entry(top, textvariable=self.authorized, state="disabled")
        self.auth_entry.grid(row=3, column=2, sticky="we", padx=(6, 12), pady=(8, 0))
        self.auth_hint = ttk.Label(top, foreground="#666",
                                   text="Só equipamentos seus. Ex.: 192.168.0.40 192.168.0.64/28")
        self.auth_hint.grid(row=4, column=2, sticky="w", padx=6)

        bar = ttk.Frame(self.root, padding=(14, 4))
        bar.pack(fill="x")
        self.progress = ttk.Progressbar(bar, mode="indeterminate", length=160)
        self.progress.pack(side="left")
        self.status = tk.StringVar(value="Pronto. Clique em Escanear (leva de 1 a 3 minutos).")
        ttk.Label(bar, textvariable=self.status).pack(side="left", padx=10)

        panes = ttk.PanedWindow(self.root, orient="vertical")
        panes.pack(fill="both", expand=True, padx=14, pady=6)

        table = ttk.Frame(panes)
        cols = ("risk", "ip", "vendor", "type", "ports")
        self.tree = ttk.Treeview(table, columns=cols, show="headings", selectmode="browse")
        for col, text, width, stretch in (("risk", "Risco", 90, False), ("ip", "IP", 130, False),
                                          ("vendor", "Fabricante", 230, True),
                                          ("type", "Tipo provável", 200, True),
                                          ("ports", "Portas abertas", 220, True)):
            self.tree.heading(col, text=text)
            self.tree.column(col, width=width, stretch=stretch, anchor="w")
        for risk, color in RISK_COLORS.items():
            self.tree.tag_configure(risk, background=color)
        sb = ttk.Scrollbar(table, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        self.tree.bind("<<TreeviewSelect>>", self._show_details)
        panes.add(table, weight=3)

        tabs = ttk.Notebook(panes)
        self.details = self._text(tabs)
        self.log = self._text(tabs)
        tabs.add(self.details.master, text="O que corrigir")
        tabs.add(self.log.master, text="Registro")
        panes.add(tabs, weight=2)
        self._write(self.details, "Selecione um dispositivo na lista para ver os problemas "
                                  "encontrados e como corrigir.")

        bottom = ttk.Frame(self.root, padding=(14, 0, 14, 12))
        bottom.pack(fill="x")
        self.summary = tk.StringVar()
        ttk.Label(bottom, textvariable=self.summary, font=("Segoe UI", 10, "bold")).pack(side="left")
        ttk.Button(bottom, text="Abrir pasta de relatórios",
                   command=lambda: open_path(reports_dir())).pack(side="right")
        self.report_btn = ttk.Button(bottom, text="Abrir relatório no navegador",
                                     state="disabled", command=self._open_report)
        self.report_btn.pack(side="right", padx=8)

    def _text(self, parent) -> tk.Text:
        frame = ttk.Frame(parent)
        text = tk.Text(frame, wrap="word", height=8, relief="flat", padx=10, pady=8,
                       font=("Segoe UI", 10), state="disabled")
        sb = ttk.Scrollbar(frame, orient="vertical", command=text.yview)
        text.configure(yscrollcommand=sb.set)
        text.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        text.tag_configure("h", font=("Segoe UI", 11, "bold"))
        text.tag_configure("muted", foreground="#666")
        for risk in RISK_COLORS:
            text.tag_configure(risk, background=RISK_COLORS[risk], font=("Segoe UI", 9, "bold"))
        return text

    @staticmethod
    def _write(widget: tk.Text, *chunks, clear: bool = True) -> None:
        """chunks: textos ou pares (texto, tag)."""
        widget.configure(state="normal")
        if clear:
            widget.delete("1.0", "end")
        for c in chunks:
            if isinstance(c, tuple):
                widget.insert("end", *c)
            else:
                widget.insert("end", c)
        widget.configure(state="disabled")

    @staticmethod
    def _guess_network() -> str:
        try:
            return discovery.guess_local_network()
        except OSError:
            return "192.168.0.0/24"

    def _toggle_creds(self) -> None:
        self.auth_entry.configure(state="normal" if self.check.get() else "disabled")
        if self.check.get():
            self.auth_entry.focus_set()

    # ------------------------------------------------------------------ varredura
    def start(self) -> None:
        if self.running:
            return
        network = self.network.get().strip()
        try:
            scan.resolve_network(network, None)
            authorized = parse_authorized(self.authorized.get()) if self.check.get() else []
            if self.check.get() and not authorized:
                raise ValueError("Digite os IPs ou faixas dos equipamentos seus em que as "
                                 "senhas de fábrica podem ser testadas.")
        except ValueError as e:
            messagebox.showerror(TITLE, str(e), parent=self.root)
            return

        self.running = True
        self.scan_btn.configure(state="disabled")
        self.report_btn.configure(state="disabled")
        self.progress.start(12)
        self.status.set("Escaneando... isso leva de 1 a 3 minutos.")
        self.summary.set("")
        self.tree.delete(*self.tree.get_children())
        self._write(self.log, "")
        self._write(self.details, "Escaneando...")
        threading.Thread(target=self._worker, args=(network, authorized), daemon=True).start()

    def _worker(self, network: str, authorized: list[str]) -> None:
        log = lambda m: self.events.put(("log", m))
        try:
            devices, meta = scan.run_scan(network=network, check_creds=bool(authorized),
                                          authorized=authorized, confirm=self._confirm, log=log)
            html_path, _ = scan.save_reports(devices, meta, reports_dir())
            log(f"[*] Relatório salvo em {html_path}")
            self.events.put(("done", (devices, html_path)))
        except Exception as e:  # mostra qualquer erro na tela em vez de travar
            self.events.put(("error", str(e)))

    def _confirm(self, ips: list[str]) -> bool:
        """Chamado na thread da varredura; pergunta na thread da tela e espera a resposta."""
        answer = {}
        done = threading.Event()

        def ask():
            answer["ok"] = messagebox.askyesno(
                TITLE, CONFIRM_TEXT.format(hosts="\n".join(ips)), icon="warning",
                default="no", parent=self.root)
            done.set()

        self.events.put(("call", ask))
        done.wait()
        return answer.get("ok", False)

    def _poll(self) -> None:
        try:
            while True:
                kind, data = self.events.get_nowait()
                if kind == "log":
                    self._write(self.log, data + "\n", clear=False)
                    self.log.see("end")
                    if data.startswith("[*]"):
                        self.status.set(data[4:])
                elif kind == "call":
                    data()
                elif kind == "done":
                    self._finish(*data)
                elif kind == "error":
                    self._stop()
                    self.status.set("A varredura falhou.")
                    self._write(self.details, f"Erro: {data}")
                    messagebox.showerror(TITLE, f"A varredura falhou:\n\n{data}", parent=self.root)
        except queue.Empty:
            pass
        self.root.after(100, self._poll)

    def _stop(self) -> None:
        self.running = False
        self.progress.stop()
        self.progress["value"] = 0
        self.scan_btn.configure(state="normal")

    def _finish(self, devices, html_path: Path) -> None:
        self._stop()
        self.devices = sorted(devices, key=lambda d: (SEVERITY_ORDER.get(risk_level(d), 9),
                                                      ipaddress.ip_address(d.ip)))
        self.by_iid = {}
        for d in self.devices:
            risk = risk_level(d)
            iid = self.tree.insert("", "end", tags=(risk,), values=(
                RISK_LABELS.get(risk, risk), d.ip, d.vendor or "desconhecido",
                getattr(d, "device_type", None) or "?",
                ", ".join(f"{p.port} ({p.service})" for p in d.open_ports) or "-"))
            self.by_iid[iid] = d
        self.last_html = html_path
        self.report_btn.configure(state="normal")
        self.summary.set(summarize(self.devices))
        self.status.set("Pronto. Relatório salvo na pasta de relatórios.")
        if self.devices:
            first = self.tree.get_children()[0]
            self.tree.selection_set(first)
            self.tree.focus(first)
        else:
            self._write(self.details, "Nenhum dispositivo encontrado. Confira se a rede "
                                      "acima é a mesma do seu Wi-Fi/cabo.")

    def _show_details(self, _event=None) -> None:
        sel = self.tree.selection()
        if not sel or sel[0] not in self.by_iid:
            return
        d = self.by_iid[sel[0]]
        head = f"{d.ip}  ·  {d.vendor or 'fabricante desconhecido'}"
        info = []
        if d.hostname:
            info.append(f"nome {d.hostname}")
        if d.mac:
            info.append(f"MAC {d.mac}")
        if getattr(d, "device_type", None):
            info.append(f"tipo provável: {d.device_type}")
        chunks = [(head + "\n", "h"), ("  ·  ".join(info) + "\n\n", "muted")]
        findings = sorted(d.findings, key=lambda f: SEVERITY_ORDER.get(f["severity"], 9))
        if not findings:
            chunks.append("Nenhum problema encontrado neste dispositivo.\n")
        for f in findings:
            sev = f["severity"]
            chunks += [(f" {RISK_LABELS.get(sev, sev)} ", sev), f"  {f['title']}\n",
                       (f"      Como corrigir: {f['fix']}\n\n", "muted")]
        banners = [p for p in d.open_ports if p.banner]
        if banners:
            chunks.append(("Identificação dos serviços\n", "h"))
            chunks += [(f"  {p.port}/{p.service}: {p.banner}\n", "muted") for p in banners]
        self._write(self.details, *chunks)

    def open_support(self) -> None:
        """Tela "Apoie o projeto". Só abre por clique; uma falha dela nunca afeta o scanner."""
        try:
            from .support_gui import open_support
            open_support(self.root)
        except Exception:  # ex.: biblioteca ausente; o resto do programa segue normal
            messagebox.showinfo("Apoie o projeto", "Contribuições temporariamente indisponíveis. "
                                "As demais funcionalidades permanecem operacionais.", parent=self.root)

    def _open_report(self) -> None:
        if self.last_html and self.last_html.exists():
            open_path(self.last_html)


def main() -> int:
    if sys.stdout is None:  # .exe sem console (--windowed)
        sys.stdout = sys.stderr = open(os.devnull, "w", encoding="utf-8")
    if os.name == "nt":
        try:  # textos nítidos em telas com zoom
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass
    root = tk.Tk()
    App(root)
    root.title(f"{TITLE} (v{__version__})")
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
