import copy
import json
import threading
import time
import unittest
import urllib.request

from zbaudit.checks import Config, audit, overlaps, weak_key
from zbaudit.collect import Snapshot, collect
from zbaudit.mqtt import MiniMQTT, MQTTError
from zbaudit.report import to_html, to_text

from . import fixtures as fx
from .fake_broker import FakeZ2M


def ids(result):
    return {f["id"].split(":")[0] for f in result.all_findings()}


def snap(**kw):
    s = Snapshot(info=copy.deepcopy(fx.INFO), devices=copy.deepcopy(fx.DEVICES),
                 states=copy.deepcopy(fx.STATES),
                 availability={"0x0000deadbeef0001": "offline", "porta_entrada": "online"},
                 networkmap=copy.deepcopy(fx.NETWORKMAP), broker="x:1883", finished=time.time())
    for k, v in kw.items():
        setattr(s, k, v)
    return s


class RulesTest(unittest.TestCase):
    def test_problem_network(self):
        r = audit(snap())
        found = ids(r)
        for expected in ["permit_join", "network_key_default", "pan_default", "coord_fw",
                         "unsupported", "offline", "lqi", "battery", "ota", "map_failed", "channel_generic"]:
            self.assertIn(expected, found, expected)
        self.assertNotIn("mqtt_anonymous", found)
        self.assertEqual(next(f for f in r.network if f["id"] == "network_key_default")["severity"], "crítica")
        sensor = next(d for d in r.devices if d.ieee == fx.SENSOR)
        self.assertEqual(sensor.lqi, 18)
        plug = next(d for d in r.devices if d.ieee == fx.PLUG)
        self.assertEqual(plug.children, 1)
        self.assertEqual(plug.risk, "ok")

    def test_healthy_network(self):
        s = snap(info=fx.healthy_info(), states={}, availability={},
                 devices=[d for d in fx.DEVICES if d["ieee_address"] != fx.GHOST])
        s.networkmap["nodes"][2].pop("failed")
        s.networkmap["links"][2]["lqi"] = 140
        r = audit(s)
        bad = [f for f in r.all_findings() if f["severity"] != "info"]
        self.assertEqual(bad, [], bad)

    def test_wifi_overlap(self):
        self.assertTrue(overlaps(11, 1))
        self.assertTrue(overlaps(14, 1))
        self.assertFalse(overlaps(15, 1))
        self.assertTrue(overlaps(18, 6))
        self.assertFalse(overlaps(20, 6))
        self.assertTrue(overlaps(24, 11))
        self.assertFalse(overlaps(25, 11))
        r = audit(snap(), Config(wifi_channels=[1]))
        f = next(f for f in r.network if f["id"] == "channel_wifi")
        self.assertIn("15", f["fix"])

    def test_keys(self):
        self.assertEqual(weak_key(fx.INFO["config"]["advanced"]["network_key"]), "default")
        self.assertEqual(weak_key([0] * 16), "repetida")
        self.assertEqual(weak_key(list(range(16))), "sequencial")
        self.assertIsNone(weak_key(fx.healthy_info()["config"]["advanced"]["network_key"]))

    def test_known_and_new_devices(self):
        r = audit(snap(), Config(known_devices=[fx.PLUG, fx.BULB, fx.SENSOR]),
                  previously_seen={fx.COORD, fx.PLUG, fx.BULB, fx.SENSOR})
        ghost = next(d for d in r.devices if d.ieee == fx.GHOST)
        gids = {f["id"].split(":")[0] for f in ghost.findings}
        self.assertTrue({"unknown", "new"} <= gids)
        self.assertEqual(ghost.risk, "alta")

    def test_overloaded_router(self):
        s = snap()
        for i in range(25):
            s.networkmap["links"].append(fx.link(f"0x{i:016x}", fx.PLUG, 200, 1))
        plug = next(d for d in audit(s).devices if d.ieee == fx.PLUG)
        self.assertIn("overloaded", {f["id"].split(":")[0] for f in plug.findings})

    def test_z2m_1x_formats(self):
        s = snap()
        s.info["permit_join"] = True
        s.info.pop("permit_join_end")
        for d in s.devices:
            d.pop("interview_state")
            d["interview_completed"] = True
        s.devices[1]["interview_completed"] = False
        s.states = {"sala/tomada": {"last_seen": "2020-01-01T10:00:00+00:00"}}
        s.networkmap = None
        r = audit(s)
        pj = next(f for f in r.network if f["id"] == "permit_join")
        self.assertEqual(pj["severity"], "crítica")
        plug = next(d for d in r.devices if d.ieee == fx.PLUG)
        pids = {f["id"].split(":")[0] for f in plug.findings}
        self.assertIn("interview", pids)
        self.assertIn("stale", pids)

    def test_reports_render(self):
        r = audit(snap())
        h = to_html(r, scan_button=True)
        self.assertIn("Auditoria da rede Zigbee", h)
        self.assertIn("porta_entrada", h)
        self.assertIn("crítica", to_text(r))


class CollectTest(unittest.TestCase):
    def test_collect_from_fake_broker(self):
        b = FakeZ2M(fx.RETAINED, {"porta_entrada": fx.STATES["porta_entrada"],
                                  "quarto/lampada": fx.STATES["quarto/lampada"],
                                  "quarto/lampada/set": {"state": "OFF"}},
                    fx.NETWORKMAP, require_auth=("ha", "segredo"))
        client = MiniMQTT("127.0.0.1", b.port, "ha", "segredo")
        s = collect(client, listen=1, log=lambda *_: None)
        self.assertEqual(len(s.devices), 5)
        self.assertIsNotNone(s.networkmap)
        self.assertEqual(s.availability["0x0000deadbeef0001"], "offline")
        self.assertEqual(s.states["porta_entrada"]["battery"], 9)
        self.assertNotIn("quarto/lampada/set", s.states)
        self.assertFalse(s.anonymous)
        self.assertEqual(b.map_requests[0]["type"], "raw")
        # Só leitura: o único tópico publicado é o pedido de mapa.
        self.assertEqual(b.published, ["zigbee2mqtt/bridge/request/networkmap"])
        r = audit(s)
        self.assertIn("ota", ids(r))

    def test_anonymous_broker_flagged(self):
        b = FakeZ2M(fx.RETAINED, {}, fx.NETWORKMAP)
        s = collect(MiniMQTT("127.0.0.1", b.port), listen=0, log=lambda *_: None)
        self.assertTrue(s.anonymous)
        self.assertIn("mqtt_anonymous", ids(audit(s)))

    def test_bad_password(self):
        b = FakeZ2M(fx.RETAINED, {}, None, require_auth=("ha", "segredo"))
        with self.assertRaises(MQTTError):
            collect(MiniMQTT("127.0.0.1", b.port, "ha", "errada"), log=lambda *_: None)

    def test_networkmap_timeout(self):
        b = FakeZ2M(fx.RETAINED, {}, None)
        s = collect(MiniMQTT("127.0.0.1", b.port), map_timeout=1, listen=0, log=lambda *_: None)
        self.assertIn("sem resposta", s.networkmap_error)
        self.assertIn("networkmap_failed", ids(audit(s)))

    def test_no_z2m(self):
        b = FakeZ2M({}, {}, None)
        with self.assertRaises(RuntimeError):
            collect(MiniMQTT("127.0.0.1", b.port), wait_bridge=1, log=lambda *_: None)


class WebTest(unittest.TestCase):
    def test_panel(self):
        from http.server import ThreadingHTTPServer
        from zbaudit.main import Auditor, State, make_handler
        a = Auditor({}, State(None))
        a.result = audit(snap())
        srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(a, None))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{srv.server_address[1]}/"
        html = urllib.request.urlopen(base).read().decode()
        self.assertIn("Auditar agora", html)
        data = json.loads(urllib.request.urlopen(base + "report.json").read())
        self.assertGreater(data["counts"]["crítica"], 0)
        srv.shutdown()

    def test_panel_blocks_outsiders(self):
        from http.server import ThreadingHTTPServer
        from zbaudit.main import Auditor, State, make_handler
        srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(Auditor({}, State(None)), {"172.30.32.2"}))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        with self.assertRaises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(f"http://127.0.0.1:{srv.server_address[1]}/")
        self.assertEqual(e.exception.code, 403)
        srv.shutdown()


if __name__ == "__main__":
    unittest.main()


class DiscoveryTest(unittest.TestCase):
    def setUp(self):
        from unittest import mock
        from zbaudit import main
        self.main = main
        self.patches = [mock.patch.object(main.ha, "available", return_value=True),
                        mock.patch.object(main.ha, "mqtt_service",
                                          return_value=(None, "Supervisor respondeu 400: Service not available"))]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()

    def test_fallback_to_candidate(self):
        from unittest import mock
        b = FakeZ2M(fx.RETAINED, {}, fx.NETWORKMAP, require_auth=("ha", "x"))
        a = self.main.Auditor({"mqtt_port": b.port, "mqtt_username": "ha", "mqtt_password": "x",
                               "request_networkmap": False}, self.main.State(None))
        with mock.patch.object(self.main, "BROKER_CANDIDATES", ["nao-existe.invalid", "127.0.0.1"]), \
                mock.patch.object(self.main, "collect",
                                  wraps=lambda c, *args, **kw: collect(c, *args, **{**kw, "listen": 0})):
            r = a.run_once()
        self.assertIsNotNone(r, a.status)
        self.assertIn("Última auditoria", a.status)

    def test_clear_error_when_nothing_found(self):
        from unittest import mock
        a = self.main.Auditor({"mqtt_port": 1}, self.main.State(None))
        with mock.patch.object(self.main, "BROKER_CANDIDATES", ["127.0.0.1"]):
            self.assertIsNone(a.run_once())
        self.assertIn("Service not available", a.status)
        self.assertIn("mqtt_host", a.status)
        self.assertNotIn("..", a.status)

    def test_auth_hint(self):
        from unittest import mock
        b = FakeZ2M(fx.RETAINED, {}, None, require_auth=("ha", "x"))
        a = self.main.Auditor({"mqtt_port": b.port}, self.main.State(None))
        with mock.patch.object(self.main, "BROKER_CANDIDATES", ["127.0.0.1"]):
            self.assertIsNone(a.run_once())
        self.assertIn("mqtt_username", a.status)
        self.assertIn("Service not available", a.status)


class HostTest(unittest.TestCase):
    def test_normalize(self):
        from zbaudit.main import normalize_host
        self.assertEqual(normalize_host("mqtt://core-mosquitto:1884/", 1883), ("core-mosquitto", 1884))
        self.assertEqual(normalize_host(" 192.168.0.10 ", 1883), ("192.168.0.10", 1883))
        self.assertEqual(normalize_host("", 1883), ("", 1883))

    def test_bad_host_falls_back(self):
        from unittest import mock
        from zbaudit import main
        b = FakeZ2M(fx.RETAINED, {}, None)
        a = main.Auditor({"mqtt_host": "homeassistant.invalid", "mqtt_port": b.port,
                          "request_networkmap": False}, main.State(None))
        with mock.patch.object(main.ha, "available", return_value=False), \
                mock.patch.object(main, "BROKER_CANDIDATES", ["127.0.0.1"]):
            r = a.run_once()
        self.assertIsNotNone(r, a.status)
