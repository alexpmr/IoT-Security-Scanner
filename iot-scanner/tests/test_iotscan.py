import base64
import socket
import socketserver
import struct
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from iotscan import creds, discovery, ports, report, scan
from iotscan.discovery import Device
from iotscan.oui import VendorLookup, normalize_mac
from iotscan.ports import PortResult


class TestOUI(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(normalize_mac("b8-27-eb-01-02-03"), "B8:27:EB:01:02:03")
        self.assertIsNone(normalize_mac("xx"))

    def test_lookup(self):
        v = VendorLookup()
        self.assertIn("Raspberry", v.lookup("b8:27:eb:aa:bb:cc"))
        self.assertIn("aleatório", v.lookup("da:a1:19:00:00:01"))
        self.assertIsNone(v.lookup("00:00:01:00:00:00"))


class TestParsers(unittest.TestCase):
    def test_arp_linux(self):
        text = ("IP address HW type Flags HW address Mask Device\n"
                "192.168.0.10 0x1 0x2 b8:27:eb:01:02:03 * wlan0\n"
                "192.168.0.11 0x1 0x0 00:00:00:00:00:00 * wlan0\n")
        self.assertEqual(discovery.parse_arp_output(text), {"192.168.0.10": "B8:27:EB:01:02:03"})

    def test_arp_macos_windows(self):
        mac = "? (192.168.0.5) at 0:17:88:a:b:c on en0 ifscope [ethernet]"
        win = "  192.168.0.6           24-0a-c4-11-22-33     dynamic"
        t = discovery.parse_arp_output(mac + "\n" + win)
        self.assertEqual(t["192.168.0.5"], "00:17:88:0A:0B:0C")
        self.assertEqual(t["192.168.0.6"], "24:0A:C4:11:22:33")

    def test_arp_windows_ptbr_cp850(self):
        raw = ("Interface: 192.168.0.5 --- 0x7\r\n"
               "  Endereço IP           Endereço físico       Tipo\r\n"
               "  192.168.0.1           50-c7-bf-aa-bb-cc     dinâmico\r\n").encode("cp850")
        t = discovery.parse_arp_output(raw.decode("ascii", errors="replace"))
        self.assertEqual(t, {"192.168.0.1": "50:C7:BF:AA:BB:CC"})

    def test_ssdp(self):
        h = discovery.parse_ssdp_response(
            b"HTTP/1.1 200 OK\r\nSERVER: Linux UPnP/1.0 Hikvision\r\nLOCATION: http://x/d.xml\r\n\r\n")
        self.assertEqual(h["SERVER"], "Linux UPnP/1.0 Hikvision")

    def test_mdns_ptr(self):
        name = discovery._encode_name("_services._dns-sd._udp.local")
        target = discovery._encode_name("_googlecast._tcp.local")
        pkt = struct.pack("!6H", 0, 0x8400, 0, 1, 0, 0) + name + \
            struct.pack("!HHIH", 12, 1, 120, len(target)) + target
        self.assertEqual(discovery.parse_mdns_ptrs(pkt), {"_googlecast._tcp.local"})

    def test_private_only(self):
        discovery.ensure_private("192.168.1.0/24")
        with self.assertRaises(ValueError):
            discovery.ensure_private("8.8.8.0/24")


class TestAuthorization(unittest.TestCase):
    def test_is_authorized(self):
        self.assertTrue(creds.is_authorized("192.168.0.10", ["192.168.0.0/28", "10.0.0.1"]))
        self.assertFalse(creds.is_authorized("192.168.0.30", ["192.168.0.0/28"]))

    def test_vendor_first_and_capped(self):
        c = creds.candidate_credentials("Hangzhou Hikvision")
        self.assertEqual(c[0], ("admin", "12345"))
        self.assertLessEqual(len(c), creds.MAX_ATTEMPTS_PER_SERVICE)


class TestDeviceType(unittest.TestCase):
    def test_camera(self):
        p = [PortResult(554, "rtsp", "alta", "")]
        self.assertEqual(ports.guess_device_type(None, p, {}, set()), "Câmera/DVR")

    def test_cast(self):
        self.assertEqual(ports.guess_device_type(None, [], {}, {"_googlecast._tcp"}),
                         "Mídia/assistente")


# ---------------- servidores falsos locais (simulam dispositivos vulneráveis)
class BasicAuthHandler(BaseHTTPRequestHandler):
    server_version = "FakeCam/1.0"
    sys_version = ""

    def do_GET(self):
        ok = "Basic " + base64.b64encode(b"admin:admin").decode()
        if self.headers.get("Authorization") == ok:
            self.send_response(200)
        else:
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="IPCam"')
        self.end_headers()

    do_HEAD = do_GET

    def log_message(self, *a):
        pass


class FakeTelnet(socketserver.BaseRequestHandler):
    def readline(self):
        buf = b""
        while b"\n" not in buf:
            chunk = self.request.recv(100)
            if not chunk:
                break
            buf += chunk
        while b"\xff" in buf:  # descarta respostas de negociação (IAC x y)
            i = buf.index(b"\xff")
            buf = buf[:i] + buf[i + 3:]
        return buf.strip()

    def handle(self):
        s = self.request
        s.sendall(bytes([255, 251, 1]) + b"login: ")
        user = self.readline()
        s.sendall(b"Password: ")
        pwd = self.readline()
        if user == b"root" and pwd == b"root":
            s.sendall(b"\r\nBusyBox v1.0\r\n# ")
        else:
            s.sendall(b"\r\nLogin incorrect\r\n")


class FakeMQTT(socketserver.BaseRequestHandler):
    def handle(self):
        if self.request.recv(64)[:1] == b"\x10":
            self.request.sendall(b"\x20\x02\x00\x00")


def serve(server):
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server.server_address[1]


class TestIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        socketserver.TCPServer.allow_reuse_address = True
        cls.http = HTTPServer(("127.0.0.1", 0), BasicAuthHandler)
        cls.tel = socketserver.ThreadingTCPServer(("127.0.0.1", 0), FakeTelnet)
        cls.mq = socketserver.ThreadingTCPServer(("127.0.0.1", 0), FakeMQTT)
        cls.http_port, cls.tel_port, cls.mq_port = serve(cls.http), serve(cls.tel), serve(cls.mq)
        creds.DELAY_BETWEEN_ATTEMPTS = 0

    @classmethod
    def tearDownClass(cls):
        for s in (cls.http, cls.tel, cls.mq):
            s.shutdown()
            s.server_close()

    def test_scan_and_banner(self):
        res = ports.scan_host("127.0.0.1", [self.http_port], banners=False)
        self.assertEqual([r.port for r in res], [self.http_port])
        ports.HTTP_PORTS.add(self.http_port)
        banner = ports.grab_banner("127.0.0.1", self.http_port)
        self.assertIn("FakeCam", banner)
        self.assertIn("IPCam", banner)

    def test_default_creds_found(self):
        d = Device(ip="127.0.0.1")
        d.open_ports = [
            PortResult(self.http_port, "http", "média", ""),
            PortResult(self.tel_port, "telnet", "crítica", ""),
            PortResult(self.mq_port, "mqtt", "alta", ""),
        ]
        titles = " | ".join(f["title"] for f in creds.audit_device(d, log=lambda m: None))
        self.assertIn("http: usuário 'admin'", titles)
        self.assertIn("telnet: usuário 'root'", titles)
        self.assertIn("MQTT aceita conexão anônima", titles)

    def test_report(self):
        d = Device(ip="127.0.0.1", mac="B8:27:EB:00:00:01")
        d.open_ports = [PortResult(23, "telnet", "crítica", "Telnet")]
        report.build_findings(d)
        self.assertEqual(report.risk_level(d), "crítica")
        meta = {"network": "127.0.0.1/32", "finished": "agora", "creds_checked": False}
        self.assertIn("crítica", report.to_html([d], meta))
        self.assertIn('"risk": "crítica"', report.to_json([d], meta))

    def test_run_scan_needs_confirmation(self):
        extra = {self.http_port: ("http", "média", "Painel web"),
                 self.mq_port: ("mqtt", "alta", "MQTT")}
        ports.IOT_PORTS.update(extra)
        try:
            kwargs = dict(hosts=["127.0.0.1"], port_list=list(extra), banners=False,
                          check_creds=True, authorized=["127.0.0.1"], log=lambda m: None)
            asked = []
            devs, meta = scan.run_scan(confirm=lambda ips: asked.append(ips) or False, **kwargs)
            self.assertEqual(asked, [["127.0.0.1"]])
            self.assertFalse(meta["creds_checked"])
            self.assertNotIn("crítica", [f["severity"] for f in devs[0].findings])
            devs, meta = scan.run_scan(confirm=lambda ips: True, **kwargs)
            self.assertTrue(meta["creds_checked"])
            titles = " | ".join(f["title"] for f in devs[0].findings)
            self.assertIn("http: usuário 'admin'", titles)
            self.assertIn("MQTT aceita conexão anônima", titles)
        finally:
            for port in extra:
                ports.IOT_PORTS.pop(port, None)

    def test_run_scan_rules(self):
        with self.assertRaises(ValueError):
            scan.run_scan(network="8.8.8.0/24", log=lambda m: None)
        with self.assertRaises(ValueError):
            scan.run_scan(hosts=["127.0.0.1"], check_creds=True, log=lambda m: None)


try:
    from iotscan import gui
except ImportError:  # Python sem tkinter
    gui = None


@unittest.skipIf(gui is None, "tkinter indisponível")
class TestGuiHelpers(unittest.TestCase):
    def test_parse_authorized(self):
        self.assertEqual(gui.parse_authorized("192.168.0.40, 192.168.0.64/28"),
                         ["192.168.0.40", "192.168.0.64/28"])
        with self.assertRaises(ValueError):
            gui.parse_authorized("8.8.8.8")
        with self.assertRaises(ValueError):
            gui.parse_authorized("camera")

    def test_summarize(self):
        a, b = Device(ip="192.168.0.2"), Device(ip="192.168.0.3")
        a.findings = [{"severity": "crítica", "title": "", "fix": ""}]
        self.assertEqual(gui.summarize([a, b]), "2 dispositivos: 1 crítico, 1 ok")


if __name__ == "__main__":
    unittest.main()
