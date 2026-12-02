"""PT2VHF Support na interface gráfica (tkinter) e regras de integração do projeto.

As chaves usadas aqui são DESCARTÁVEIS, geradas em memória a cada execução e nunca gravadas:
não são chaves de produção. A "rede" é simulada, o navegador nunca é aberto de verdade e
nenhum pagamento é feito.
"""
import base64
import json
import re
import tempfile
import unittest
from decimal import Decimal
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from iotscan.support import SupportService, crypto, pix, schema, trust

ROOT = Path(__file__).resolve().parents[1]          # iot-scanner/
REPO = ROOT.parent
PACKAGE = ROOT / "iotscan"
SUPPORT_SOURCES = {p.name: p.read_text(encoding="utf-8") for p in (PACKAGE / "support").glob("*.py")}
DIALOG_SOURCE = (PACKAGE / "support_gui.py").read_text(encoding="utf-8") if (PACKAGE / "support_gui.py").exists() else ""
GUI_SOURCE = (PACKAGE / "gui.py").read_text(encoding="utf-8")
WARNING = "Antes de confirmar o Pix, confira o nome e os dados do beneficiário apresentados pelo seu banco."
NOW = 1_800_000_000  # 2027-01-15T08:00:00Z
PEM_PRIVATE = "PRIVATE " + "KEY-----"   # montado em partes para este arquivo não se acusar
TEST_PIX_KEY = "teste-nao-usar@example.invalid"   # domínio reservado: não pertence a ninguém

try:
    import tkinter as _tkinter  # noqa: F401
    HAS_TKINTER = True
except ImportError:
    HAS_TKINTER = False
try:
    import tkinter as tk
    _root = tk.Tk()
    _root.destroy()
except Exception:  # sem tkinter ou sem tela
    tk = None


def signed_service(directory, *, tamper=False, **overrides):
    """Serviço com chave de teste descartável (TEST-ONLY) e rede simulada."""
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    key_id = crypto.key_id(public)
    document = {"schema_version": 1, "config_version": 1, "issued_at": "2027-01-15T07:00:00Z",
                "expires_at": "2027-02-15T07:00:00Z", "enabled": True,
                "pix": {"enabled": True, "key": TEST_PIX_KEY, "merchant_name": "TESTE NAO USAR",
                        "merchant_city": "BRASILIA", "currency": "BRL", "suggested_amounts": [10, 25, 50, 100]},
                "buy_me_a_coffee": {"enabled": True, "url": "https://buymeacoffee.com/pt2vhf"},
                "github_sponsors": {"enabled": True, "url": "https://github.com/sponsors/alexpmr"}}
    document.update(overrides)
    raw = json.dumps(document).encode()
    files = {trust.CONFIG_URL: raw, trust.SIGNATURE_URL: crypto.build_signature_file(key_id, private.sign(raw))}
    if tamper:
        files[trust.CONFIG_URL] = raw.replace(b"TESTE NAO USAR", b"OUTRO BENEFICI")
    return SupportService(directory, fetch=lambda url, limit: files[url], now=lambda: NOW, spawn=lambda fn: fn(),
                          trusted={key_id: base64.b64encode(public).decode()}, revoked=frozenset())


class TrustAnchors(unittest.TestCase):
    def test_trusted_keys_are_exactly_the_production_public_key(self):
        self.assertEqual(trust.TRUSTED_KEYS, {"c166fd0e203c8a4c": "wq5Jb4iLSJ4G1O1eb8aH+rUFa2HTVQFMLYbb8PUE9GQ="})
        self.assertEqual(trust.REVOKED_KEY_IDS, frozenset())
        raw = base64.b64decode(trust.TRUSTED_KEYS["c166fd0e203c8a4c"], validate=True)
        self.assertEqual(crypto.key_id(raw), "c166fd0e203c8a4c")

    def test_fixed_endpoints_and_destinations(self):
        self.assertEqual(trust.CONFIG_URL, "https://www.pt2vhf.com/api/support.json")
        self.assertEqual(trust.SIGNATURE_URL, "https://www.pt2vhf.com/api/support.json.sig")
        self.assertEqual(trust.GITHUB_SPONSORS_URL, "https://github.com/sponsors/alexpmr")
        self.assertEqual(trust.BUYMEACOFFEE_URL, "https://buymeacoffee.com/pt2vhf")
        self.assertEqual(trust.SITE_URL, "https://www.pt2vhf.com")

    def test_user_agent_identifies_only_program_and_version(self):
        from iotscan import __version__
        from iotscan.support import client
        self.assertEqual(client.USER_AGENT, "PT2VHF-IoT-Security-Scanner/" + __version__)

    def test_no_private_key_in_the_repository(self):
        for path in REPO.rglob("*"):
            if ".git" in path.parts or not path.is_file() or path.suffix not in (
                    ".py", ".md", ".json", ".pem", ".key", ".txt", ".yml", ".yaml", ".bat", ".cfg", ".toml"):
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            self.assertFalse(PEM_PRIVATE in text, path)

    def test_no_switch_disables_verification(self):
        package = "\n".join(SUPPORT_SOURCES.values())
        for forbidden in ("os.environ", "getenv"):
            self.assertNotIn(forbidden, package, forbidden)
        sources = package + DIALOG_SOURCE
        for forbidden in ("DEBUG", "skip_verify", "insecure", "verify=False", "CERT_NONE",
                          "_create_unverified_context", "check_hostname = False", "check_hostname=False"):
            self.assertNotIn(forbidden, sources, forbidden)


class Isolation(unittest.TestCase):
    def test_no_feature_depends_on_contributions(self):
        users = sorted(p.name for p in PACKAGE.glob("*.py")
                       if re.search(r"from \.support|from \. import support|support_gui|iotscan\.support",
                                    p.read_text(encoding="utf-8")))
        self.assertEqual(users, ["gui.py", "support_gui.py"])
        # A janela só importa o diálogo dentro do clique, nunca no carregamento.
        self.assertNotRegex(GUI_SOURCE, r"(?m)^from \.support|^from \. import .*support|^import .*support")

    def test_no_tracking_external_qr_or_other_addresses(self):
        support = "\n".join(SUPPORT_SOURCES.values()) + DIALOG_SOURCE
        for forbidden in ("qrserver", "chart.googleapis", "google-analytics", "gtag(", "analytics", "facebook"):
            self.assertFalse(forbidden in support.lower(), forbidden)
        found = set(re.findall(r"https?://[A-Za-z0-9.-]+[A-Za-z0-9/._-]*", support))
        self.assertEqual(found, {"https://www.pt2vhf.com/api/support.json", "https://www.pt2vhf.com",
                                 "https://github.com/sponsors/alexpmr", "https://buymeacoffee.com/pt2vhf"})

    def test_dependencies_are_declared_and_bundled(self):
        requirements = (ROOT / "requirements.txt").read_text(encoding="utf-8")
        self.assertRegex(requirements, r"(?m)^cryptography>=42")
        self.assertRegex(requirements, r"(?m)^segno>=1\.6")
        build = (ROOT / "tools" / "build_exe.bat").read_text(encoding="utf-8")
        self.assertIn("requirements.txt", build)
        self.assertIn("iotscan.support_gui", build)

    def test_published_example_and_schema_match_the_application(self):
        folder = ROOT / "docs" / "support"
        example = schema.validate_config(schema.parse_strict((folder / "support.example.json").read_bytes(),
                                                             trust.MAX_CONFIG_BYTES))
        self.assertTrue(all(not m["enabled"] for m in example["methods"].values()))
        described = json.loads((folder / "support.schema.json").read_text(encoding="utf-8"))
        self.assertEqual(tuple(described["required"]), schema._ROOT)
        for name, keys in schema._METHODS.items():
            self.assertEqual(tuple(described["properties"][name]["required"]), keys)
        self.assertTrue((folder / "README.md").is_file())


@unittest.skipUnless(HAS_TKINTER, "tkinter indisponível")
class Money(unittest.TestCase):
    def test_brazilian_format_without_floats(self):
        from iotscan.support_gui import money
        self.assertEqual(money("10.00"), "R$ 10,00")
        self.assertEqual(money("1234.50"), "R$ 1.234,50")
        self.assertEqual(money("10000.00"), "R$ 10.000,00")
        self.assertNotIn("float(", DIALOG_SOURCE)


@unittest.skipUnless(HAS_TKINTER, "tkinter indisponível")
class DialogTexts(unittest.TestCase):
    def test_required_texts(self):
        from iotscan import support_gui
        shown = "\n".join(v for v in vars(support_gui).values() if isinstance(v, str)) + DIALOG_SOURCE
        for text in (WARNING, "Apoie o projeto", "PT2VHF Support",
                     "Todos os aplicativos PT2VHF são 100% gratuitos, sem publicidade, assinaturas obrigatórias "
                     "ou limitações de funcionalidades.",
                     "O aplicativo nunca pede senha, token, código de autenticação ou dados de cartão, e não "
                     "acompanha nem confirma pagamentos.",
                     "Copiar não confirma o pagamento", "Obrigado pelo apoio! 73 de PT2VHF"):
            self.assertTrue(text in shown, text)
        for forbidden in ("show=", "senha do banco:", "cartão:"):
            self.assertFalse(forbidden in DIALOG_SOURCE, forbidden)


@unittest.skipIf(tk is None, "tkinter ou tela indisponível")
class Window(unittest.TestCase):
    def setUp(self):
        self.root = tk.Tk()
        self.root.withdraw()
        self.addCleanup(self.root.destroy)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name) / "support"

    def pump(self, n=5):
        for _ in range(n):
            self.root.update()

    def walk(self, widget):
        yield widget
        for child in widget.winfo_children():
            yield from self.walk(child)

    def texts(self, widget):
        out = []
        for w in self.walk(widget):
            try:
                out.append(str(w.cget("text")))
            except tk.TclError:
                pass
        return out

    def dialog(self, service):
        from iotscan import support_gui
        dlg = support_gui.SupportDialog(self.root, service_factory=lambda: service)
        self.addCleanup(lambda: dlg.winfo_exists() and dlg.destroy())
        self.pump()
        return dlg

    def test_button_in_main_window_and_nothing_fetched_at_startup(self):
        from iotscan import gui
        with mock.patch("iotscan.support.service.SupportService.__init__", side_effect=AssertionError("cedo")) as init:
            app = gui.App(self.root)
            self.pump()
        init.assert_not_called()
        buttons = [w for w in self.walk(self.root) if isinstance(w, (tk.Button,)) or w.winfo_class() == "TButton"]
        self.assertIn("♥ Apoie o projeto", [str(b.cget("text")) for b in buttons])
        self.assertTrue(callable(app.open_support))

    def test_valid_configuration_shows_methods_and_generates_identical_pix(self):
        dlg = self.dialog(signed_service(self.dir))
        texts = self.texts(dlg)
        for amount in ("R$ 10,00", "R$ 25,00", "R$ 50,00", "R$ 100,00", "Valor livre"):
            self.assertIn(amount, texts)
        self.assertIn(WARNING, texts)
        self.assertIn("github.com", texts)
        self.assertIn("buymeacoffee.com", texts)
        dlg.generate("25.00")
        self.pump()
        expected = pix.build_payload(TEST_PIX_KEY, "TESTE NAO USAR", "BRASILIA", Decimal("25.00"))
        self.assertEqual(dlg.payload, expected)
        self.assertEqual(dlg.payload_text.get("1.0", "end-1c"), expected)
        self.assertGreater(len(dlg.qr_canvas.find_all()), 50)
        self.assertIn("TESTE NAO USAR — BRASILIA", self.texts(dlg))
        dlg.generate(None)
        self.pump()
        self.assertEqual(dlg.payload, pix.build_payload(TEST_PIX_KEY, "TESTE NAO USAR", "BRASILIA", None))

    def test_typed_amount_limits(self):
        dlg = self.dialog(signed_service(self.dir))
        for bad in ("0,99", "10000,01", "abc", "", "1e3"):
            dlg.custom.set(bad)
            dlg.generate_custom()
            self.pump()
            self.assertIsNone(dlg.payload, bad)
        dlg.custom.set("12,34")
        dlg.generate_custom()
        self.assertEqual(dlg.payload, pix.build_payload(TEST_PIX_KEY, "TESTE NAO USAR", "BRASILIA", Decimal("12.34")))

    def test_copy_uses_code_in_memory_not_the_field(self):
        dlg = self.dialog(signed_service(self.dir))
        dlg.generate("10.00")
        dlg.payload_text.configure(state="normal")
        dlg.payload_text.delete("1.0", "end")
        dlg.payload_text.insert("1.0", "ADULTERADO")
        dlg.copy()
        self.assertEqual(self.root.clipboard_get(), dlg.payload)
        self.assertIn("Copiar não confirma o pagamento", dlg.copy_status.get())

    def test_links_open_only_the_validated_address_in_the_default_browser(self):
        dlg = self.dialog(signed_service(self.dir))
        with mock.patch("webbrowser.open") as opened:
            dlg.open_link("github_sponsors")
            dlg.open_link("buy_me_a_coffee")
            dlg.open_link("site")
            dlg.open_link("paypal")
        self.assertEqual([c.args[0] for c in opened.call_args_list],
                         ["https://github.com/sponsors/alexpmr", "https://buymeacoffee.com/pt2vhf",
                          "https://www.pt2vhf.com"])

    def test_tampered_configuration_shows_unavailable(self):
        dlg = self.dialog(signed_service(self.dir, tamper=True))
        texts = self.texts(dlg)
        self.assertIn("Contribuições temporariamente indisponíveis. "
                      "As demais funcionalidades permanecem operacionais.", texts)
        self.assertNotIn("R$ 10,00", texts)
        self.assertNotIn("github.com", texts)
        self.assertIn(WARNING, texts)
        with mock.patch("webbrowser.open") as opened:
            dlg.open_link("github_sponsors")
        opened.assert_not_called()

    def test_hostile_text_is_shown_as_plain_text(self):
        # Nome com marcação não passa no esquema; nada habilita e nada é interpretado.
        dlg = self.dialog(signed_service(self.dir, pix={
            "enabled": True, "key": TEST_PIX_KEY, "merchant_name": "<b>x</b>", "merchant_city": "BRASILIA",
            "currency": "BRL", "suggested_amounts": [10]}))
        self.assertNotIn("R$ 10,00", self.texts(dlg))

    def test_module_failure_never_breaks_the_window(self):
        from iotscan import support_gui

        def broken():
            raise ImportError("sem cryptography")
        dlg = support_gui.SupportDialog(self.root, service_factory=broken)
        self.addCleanup(dlg.destroy)
        self.pump()
        self.assertIn("Contribuições temporariamente indisponíveis. "
                      "As demais funcionalidades permanecem operacionais.", self.texts(dlg))


if __name__ == "__main__":
    unittest.main()
