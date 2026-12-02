"""Tela "Apoie o projeto" (PT2VHF Support) da interface gráfica.

Contribuição voluntária por Pix, Buy Me a Coffee e GitHub Sponsors. O scanner continua 100%
gratuito: nenhuma função dele consulta este módulo, e qualquer falha aqui só mostra
"Contribuições temporariamente indisponíveis" nesta janela.

* Nada é consultado até o usuário abrir a tela; a consulta roda em segundo plano
  (``SupportService.status``) e a janela só acompanha o resultado.
* Os meios exibidos vêm só de configuração assinada e validada (``iotscan.support``).
* Todo texto recebido entra em widgets como texto puro (``text=``), nunca como marcação.
* O Pix Copia e Cola e o QR Code são gerados no aparelho. O botão de copiar usa o código
  guardado em memória, não o texto do campo.
* Links abrem no navegador padrão do sistema, com o endereço conferido de novo no clique.
"""
from __future__ import annotations

import logging
import os
import sys
import threading
import webbrowser
from decimal import Decimal
from pathlib import Path

import tkinter as tk
from tkinter import ttk

LOG = logging.getLogger("iotscan.support")

TITLE = "Apoie o projeto"
UNAVAILABLE = ("Contribuições temporariamente indisponíveis. "
               "As demais funcionalidades permanecem operacionais.")
INTRO = ("Todos os aplicativos PT2VHF são 100% gratuitos, sem publicidade, assinaturas obrigatórias "
         "ou limitações de funcionalidades. Sua contribuição voluntária ajuda a manter a "
         "infraestrutura, os equipamentos de teste e o desenvolvimento de novas funcionalidades.")
WARNING = "Antes de confirmar o Pix, confira o nome e os dados do beneficiário apresentados pelo seu banco."
NEVER_ASKS = ("O aplicativo nunca pede senha, token, código de autenticação ou dados de cartão, e não "
              "acompanha nem confirma pagamentos.")
HOW_TO_PAY = ("Como pagar: abra o aplicativo do seu banco, escolha Pix e leia o QR Code, ou cole o "
              "código em Pix Copia e Cola.")
COPIED = "Código Pix copiado. Copiar não confirma o pagamento: conclua no aplicativo do seu banco."
LINKS_NOTE = ("Os links abrem no navegador padrão do sistema. O pagamento é feito no site do serviço, "
              "nunca dentro do aplicativo.")
THANKS = "Obrigado pelo apoio! 73 de PT2VHF"
LINKS = (("buy_me_a_coffee", "☕ Buy Me a Coffee — contribuição internacional"),
         ("github_sponsors", "♥ GitHub Sponsors — contribuição avulsa ou recorrente"))
POLL_MS = 800
POLL_TRIES = 25
QR_QUIET = 4          # margem obrigatória do QR, em módulos
QR_PIXELS = 220
WRAP = 640           # largura do texto; mantém a janela abaixo de ~760 px de altura

_service = None
_service_lock = threading.Lock()


def data_dir() -> Path:
    """Pasta do cache e do estado: %LOCALAPPDATA%\\iotscan\\support no Windows."""
    if os.name == "nt" and os.environ.get("LOCALAPPDATA"):
        base = Path(os.environ["LOCALAPPDATA"])
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support"
    else:
        base = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share")
    return base / "iotscan" / "support"


def shared_service():
    """Serviço único do programa, criado no primeiro clique (não na abertura do programa)."""
    global _service
    with _service_lock:
        if _service is None:
            from .support import SupportService   # importa cryptography só aqui
            _service = SupportService(data_dir())
        return _service


def money(value: str) -> str:
    """'1234.50' -> 'R$ 1.234,50', com Decimal (sem ponto flutuante)."""
    amount = Decimal(value).quantize(Decimal("0.01"))
    whole, cents = str(amount).split(".")
    groups = []
    while len(whole) > 3:
        groups.insert(0, whole[-3:])
        whole = whole[:-3]
    groups.insert(0, whole)
    return "R$ " + ".".join(groups) + "," + cents


class SupportDialog(tk.Toplevel):
    def __init__(self, master, service_factory=shared_service):
        super().__init__(master)
        self.title(TITLE)
        self.resizable(False, True)
        self.transient(master)
        self._factory = service_factory
        self._service = None
        self._links: dict[str, str] = {}
        self._tries = 0
        self._poll_id = None
        self.payload: str | None = None
        self.status = tk.StringVar(value="Verificando os meios de contribuição...")
        self.custom = tk.StringVar()
        self.copy_status = tk.StringVar()
        self.beneficiary = tk.StringVar()
        self.amount_text = tk.StringVar()
        self._build()
        self.bind("<Escape>", lambda _e: self.destroy())
        self.protocol("WM_DELETE_WINDOW", self.destroy)
        self.after_idle(self._load)

    # ------------------------------------------------------------------ tela
    def _build(self) -> None:
        body = ttk.Frame(self, padding=(16, 12))
        body.pack(fill="both", expand=True)
        ttk.Label(body, text="♥ PT2VHF Support", font=("Segoe UI", 14, "bold")).pack(anchor="w")
        ttk.Label(body, text=INTRO, wraplength=WRAP, justify="left").pack(anchor="w", pady=(4, 6))
        ttk.Label(body, textvariable=self.status, foreground="#8a1c1c", wraplength=WRAP,
                  justify="left").pack(anchor="w")

        self.pix_frame = ttk.LabelFrame(body, text="Pix — contribuição em reais", padding=10)
        ttk.Label(self.pix_frame, text="Escolha um valor para gerar o QR Code e o Pix Copia e Cola.").pack(anchor="w")
        self.amounts = ttk.Frame(self.pix_frame)
        self.amounts.pack(anchor="w", pady=6)
        row = ttk.Frame(self.pix_frame)
        row.pack(anchor="w")
        ttk.Label(row, text="Outro valor (R$)").pack(side="left")
        entry = ttk.Entry(row, textvariable=self.custom, width=12)
        entry.pack(side="left", padx=6)
        entry.bind("<Return>", lambda _e: self.generate_custom())
        ttk.Button(row, text="Gerar Pix", command=self.generate_custom).pack(side="left")
        self.range_label = ttk.Label(row, foreground="#666")
        self.range_label.pack(side="left", padx=8)

        self.result = ttk.Frame(self.pix_frame)
        info = ttk.Frame(self.result)
        info.pack(side="left", fill="y", padx=(0, 10))
        self.qr_canvas = tk.Canvas(self.result, width=QR_PIXELS, height=QR_PIXELS, background="#ffffff",
                                   highlightthickness=0)
        self.qr_canvas.pack(side="left")
        ttk.Label(info, text="Beneficiário esperado:").pack(anchor="w")
        ttk.Label(info, textvariable=self.beneficiary, font=("Segoe UI", 10, "bold"),
                  wraplength=300).pack(anchor="w")
        line = ttk.Frame(info)
        line.pack(anchor="w", pady=(4, 0))
        ttk.Label(line, text="Valor:").pack(side="left")
        ttk.Label(line, textvariable=self.amount_text, wraplength=250).pack(side="left", padx=(4, 0))
        ttk.Label(info, text="Pix Copia e Cola").pack(anchor="w", pady=(4, 0))
        self.payload_text = tk.Text(info, width=40, height=4, wrap="char", font=("Consolas", 8))
        self.payload_text.pack(anchor="w")
        self.payload_text.configure(state="disabled")
        ttk.Button(info, text="Copiar código Pix", command=self.copy).pack(anchor="w", pady=4)
        ttk.Label(info, textvariable=self.copy_status, wraplength=300, foreground="#1d5e2f").pack(anchor="w")
        ttk.Label(self.pix_frame, text=HOW_TO_PAY, wraplength=WRAP, justify="left").pack(anchor="w", pady=(6, 0))
        self.pix_anchor = ttk.Frame(body)        # posição do quadro Pix quando habilitado
        self.pix_anchor.pack(fill="x")

        # Aviso e garantias ficam sempre visíveis, com ou sem Pix habilitado.
        ttk.Label(body, text=WARNING, wraplength=WRAP, justify="left",
                  font=("Segoe UI", 10, "bold")).pack(anchor="w", pady=(10, 0))
        ttk.Label(body, text=NEVER_ASKS, wraplength=WRAP, justify="left").pack(anchor="w", pady=(4, 0))

        self.links_frame = ttk.Frame(body)
        self.links_anchor = ttk.Frame(body)
        self.links_anchor.pack(fill="x")
        self.link_rows = {}
        links_row = ttk.Frame(self.links_frame)
        links_row.pack(anchor="w")
        for method, label in LINKS:
            line = ttk.Frame(links_row)
            button = ttk.Button(line, text=label, command=lambda m=method: self.open_link(m))
            button.pack(side="left")
            host = ttk.Label(line, foreground="#666")   # servidor de destino, ao lado do link
            host.pack(side="left", padx=(4, 12))
            self.link_rows[method] = (line, host)
        ttk.Label(self.links_frame, text=LINKS_NOTE, wraplength=WRAP, justify="left",
                  foreground="#666").pack(anchor="w", pady=(4, 0))

        foot = ttk.Frame(body)
        foot.pack(fill="x", pady=(12, 0))
        ttk.Label(foot, text=THANKS).pack(side="left")
        site = ttk.Label(foot, text="www.pt2vhf.com", foreground="#0b5cad", cursor="hand2")
        site.pack(side="left", padx=8)
        site.bind("<Button-1>", lambda _e: self.open_link("site"))
        ttk.Button(foot, text="Fechar", command=self.destroy).pack(side="right")

    # ------------------------------------------------------------ consulta
    def _load(self) -> None:
        self._poll_id = None
        try:
            if self._service is None:
                self._service = self._factory()
            state = self._service.status()
        except Exception as exc:  # falha segura: nunca derruba a janela principal
            LOG.info("PT2VHF Support: indisponível (%s)", type(exc).__name__)
            state = {"available": False, "state": "unavailable", "methods": {}}
        if not self.winfo_exists():
            return
        if state.get("state") == "loading" and self._tries < POLL_TRIES:
            self._tries += 1
            self._poll_id = self.after(POLL_MS, self._load)
            return
        self._render(state if state.get("state") != "loading" else {"available": False, "methods": {}})

    def destroy(self) -> None:
        if self._poll_id is not None:
            try:
                self.after_cancel(self._poll_id)
            except tk.TclError:
                pass
        super().destroy()

    def _render(self, state: dict) -> None:
        usable = state.get("available") is True
        methods = state.get("methods") or {}
        self.status.set("" if usable else UNAVAILABLE)
        pix = methods.get("pix") or {}
        for child in self.amounts.winfo_children():
            child.destroy()
        if usable and pix.get("enabled") is True:
            for amount in pix["amounts"]:
                ttk.Button(self.amounts, text=money(amount),
                           command=lambda a=amount: self.generate(a)).pack(side="left", padx=(0, 4))
            free = ttk.Button(self.amounts, text="Valor livre", command=lambda: self.generate(None))
            free.pack(side="left")
            self.range_label.configure(text="Mínimo %s · máximo %s" % (money(pix["min_amount"]),
                                                                     money(pix["max_amount"])))
            self.pix_frame.pack(in_=self.pix_anchor, fill="x", pady=(8, 0))
            self.pix_frame.lift(self.pix_anchor)     # criado antes do ponto de encaixe: trazer à frente
        else:
            self.pix_frame.pack_forget()
        self._links = {}
        any_link = False
        for method, _label in LINKS:
            line, host = self.link_rows[method]
            entry = methods.get(method) or {}
            if usable and entry.get("enabled") is True:
                url = self._validated(method, entry.get("url"))
            else:
                url = None
            if url:
                from urllib.parse import urlsplit
                host.configure(text=urlsplit(url).hostname)
                line.pack(side="left", pady=2)
                self._links[method] = url
                any_link = True
            else:
                host.configure(text="")
                line.pack_forget()
        if any_link:
            self.links_frame.pack(in_=self.links_anchor, fill="x", pady=(10, 0))
            self.links_frame.lift(self.links_anchor)
        else:
            self.links_frame.pack_forget()

    @staticmethod
    def _validated(method: str, url):
        try:
            from .support import urls
            return urls.validate(method, url)
        except Exception:
            return None

    # --------------------------------------------------------------- ações
    def _reset_pix(self) -> None:
        self.payload = None
        self.copy_status.set("")
        self.beneficiary.set("")
        self.amount_text.set("")
        self.payload_text.configure(state="normal")
        self.payload_text.delete("1.0", "end")
        self.payload_text.configure(state="disabled")
        self.qr_canvas.delete("all")
        self.result.pack_forget()

    def generate_custom(self) -> None:
        text = self.custom.get().strip()
        if not text:
            self._reset_pix()
            self.status.set("Informe um valor.")
            return
        self.generate(text)

    def generate(self, amount) -> None:
        """Gera o Pix para ``amount`` (texto como '25.00' ou '25,5'); None = valor livre."""
        self._reset_pix()
        try:
            if self._service is None:
                raise ValueError(UNAVAILABLE)
            result = self._service.pix(amount)
        except ValueError as exc:
            self.status.set(str(exc) or UNAVAILABLE)
            return
        except Exception as exc:
            LOG.info("PT2VHF Support: Pix não gerado (%s)", type(exc).__name__)
            self.status.set(UNAVAILABLE)
            return
        self.status.set("")
        self.payload = result["payload"]
        self.beneficiary.set(result["merchant_name"] + " — " + result["merchant_city"])
        self.amount_text.set(money(result["amount"]) if result["amount"]
                             else "Valor livre (informado por você no aplicativo do banco)")
        self.payload_text.configure(state="normal")
        self.payload_text.insert("1.0", self.payload)
        self.payload_text.configure(state="disabled")
        self._draw_qr(result["qr"])
        self.result.pack(anchor="w", pady=(8, 0))

    def _draw_qr(self, rows) -> None:
        total = len(rows) + 2 * QR_QUIET
        scale = max(2, QR_PIXELS // total)
        size = total * scale
        self.qr_canvas.configure(width=size, height=size)
        self.qr_canvas.delete("all")
        for r, row in enumerate(rows):
            c = 0
            while c < len(row):        # junta módulos escuros vizinhos numa só faixa
                if row[c] != "1":
                    c += 1
                    continue
                start = c
                while c < len(row) and row[c] == "1":
                    c += 1
                x0, y0 = (start + QR_QUIET) * scale, (r + QR_QUIET) * scale
                self.qr_canvas.create_rectangle(x0, y0, (c + QR_QUIET) * scale, y0 + scale,
                                                fill="#000000", width=0)

    def copy(self) -> None:
        if not self.payload:
            return
        # A cópia sai do código guardado em memória, nunca do que estiver no campo.
        self.clipboard_clear()
        self.clipboard_append(self.payload)
        self.copy_status.set(COPIED)

    def open_link(self, method: str) -> None:
        """Abre no navegador padrão o endereço validado, conferido de novo agora."""
        try:
            if method == "site":
                from .support import trust, urls
                url = urls.validate("site", trust.SITE_URL)
            elif method in self._links and self._service is not None:
                url = self._service.url(method)
                if url != self._links[method]:
                    raise ValueError("endereço mudou")
            else:
                return
        except Exception:
            self.status.set(UNAVAILABLE)
            return
        webbrowser.open(url, new=2)


_open_dialog: SupportDialog | None = None


def open_support(master) -> None:
    """Abre a tela (ou traz para a frente a que já está aberta)."""
    global _open_dialog
    if _open_dialog is not None and _open_dialog.winfo_exists():
        _open_dialog.lift()
        _open_dialog.focus_set()
        return
    _open_dialog = SupportDialog(master)
