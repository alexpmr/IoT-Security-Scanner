# Graph Report - iot-security-scanner  (2026-12-02)

## Corpus Check
- 38 files · ~15,613 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 6 file(s) not represented in the graph (top: .bat 4, (none) 2)

## Summary
- 443 nodes · 899 edges · 19 communities (13 shown, 6 thin omitted)
- Extraction: 96% EXTRACTED · 4% INFERRED · 0% AMBIGUOUS · INFERRED: 35 edges (avg confidence: 0.88)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `d3318f9d`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- main.py
- test_zbaudit.py
- test_iotscan.py
- checks.py
- run_scan
- discovery.py
- config.yaml
- creds.py
- steps
- iotscan: protótipo de scanner de segurança IoT
- Auditor Zigbee (add-on do Home Assistant)
- build_windows.py
- CHANGELOG.md
- repository.yaml
- App
- IoT Security Scanner
- FakeTelnet
- CLAUDE.md

## God Nodes (most connected - your core abstractions)
1. `MiniMQTT` - 23 edges
2. `audit()` - 20 edges
3. `run_scan()` - 19 edges
4. `collect()` - 19 edges
5. `App` - 16 edges
6. `FakeZ2M` - 16 edges
7. `run_cli()` - 15 edges
8. `options` - 15 edges
9. `schema` - 15 edges
10. `Auditor` - 14 edges

## Surprising Connections (you probably didn't know these)
- `Auditor` --uses--> `Config`  [INFERRED]
  zigbee-auditor/zigbee_auditor/app/zbaudit/main.py → zigbee-auditor/zigbee_auditor/app/zbaudit/checks.py
- `Auditor` --uses--> `MiniMQTT`  [INFERRED]
  zigbee-auditor/zigbee_auditor/app/zbaudit/main.py → zigbee-auditor/zigbee_auditor/app/zbaudit/mqtt.py
- `Auditor` --uses--> `MQTTError`  [INFERRED]
  zigbee-auditor/zigbee_auditor/app/zbaudit/main.py → zigbee-auditor/zigbee_auditor/app/zbaudit/mqtt.py
- `run_cli()` --uses--> `Config`  [INFERRED]
  zigbee-auditor/zigbee_auditor/app/zbaudit/main.py → zigbee-auditor/zigbee_auditor/app/zbaudit/checks.py
- `main()` --calls--> `run_scan()`  [EXTRACTED]
  iot-scanner/iotscan/cli.py → iot-scanner/iotscan/scan.py

## Import Cycles
- None detected.

## Communities (19 total, 6 thin omitted)

### Community 0 - "main.py"
Cohesion: 0.08
Nodes (27): available(), _call(), mqtt_service(), notify(), set_sensor(), _token(), Auditor, log() (+19 more)

### Community 1 - "test_zbaudit.py"
Cohesion: 0.08
Nodes (15): enc_len(), FakeZ2M, pub(), CollectTest, DiscoveryTest, HostTest, ids(), collect() (+7 more)

### Community 2 - "test_iotscan.py"
Cohesion: 0.05
Nodes (21): main(), parse_args(), main(), open_path(), summarize(), load_oui_file(), normalize_mac(), VendorLookup (+13 more)

### Community 3 - "checks.py"
Cohesion: 0.10
Nodes (20): healthy_info(), link(), RulesTest, snap(), WebTest, audit(), AuditResult, Config (+12 more)

### Community 4 - "run_scan"
Cohesion: 0.12
Nodes (11): _clean(), grab_banner(), guess_device_type(), _is_open(), PortResult, scan_host(), build_findings(), now() (+3 more)

### Community 5 - "discovery.py"
Cohesion: 0.10
Nodes (19): Device, discover(), dev(), _encode_name(), ensure_private(), guess_local_network(), mdns_discover(), parse_arp_output() (+11 more)

### Community 6 - "config.yaml"
Cohesion: 0.04
Nodes (44): arch, boot, description, hassio_api, homeassistant_api, ingress, ingress_port, name (+36 more)

### Community 7 - "creds.py"
Cohesion: 0.16
Nodes (12): audit_device(), candidate_credentials(), check_ftp(), check_http_basic(), check_mqtt_anonymous(), check_telnet(), _http_request(), is_authorized() (+4 more)

### Community 8 - "steps"
Cohesion: 0.09
Nodes (22): defaults, runs-on, steps, run, jobs, build, name, on (+14 more)

### Community 9 - "iotscan: protótipo de scanner de segurança IoT"
Cohesion: 0.17
Nodes (11): Estrutura, Interface gráfica, iotscan.exe (arquivo único), iotscan-gui.exe (janela), iotscan: protótipo de scanner de segurança IoT, O que ela faz, Próximos passos sugeridos, Testes (+3 more)

### Community 10 - "Auditor Zigbee (add-on do Home Assistant)"
Cohesion: 0.20
Nodes (8): Auditor Zigbee (add-on do Home Assistant), Instalar (add-on local), Rodar no PC, sem instalar no HA, Testes, Auditor Zigbee, O que não dá para checar pelo MQTT, O que é verificado, Opções

### Community 12 - "CHANGELOG.md"
Cohesion: 0.40
Nodes (4): 0.1.0, 0.1.1, 0.1.2, 0.1.3

### Community 16 - "IoT Security Scanner"
Cohesion: 0.50
Nodes (3): IoT Security Scanner, Mapa do código (graphify), Testes

## Knowledge Gaps
- **6 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `App` connect `App` to `test_iotscan.py`?**
  _High betweenness centrality (0.045) - this node is a cross-community bridge._
- **Are the 3 inferred relationships involving `MiniMQTT` (e.g. with `CollectTest` and `collect()`) actually correct?**
  _`MiniMQTT` has 3 INFERRED edges - model-reasoned connections that need verification._
- **Should `main.py` be split into smaller, more focused modules?**
  _Cohesion score 0.08246753246753247 - nodes in this community are weakly interconnected._
- **Why does `MiniMQTT` connect `test_zbaudit.py` to `main.py`?**
  _High betweenness centrality (0.030) - this node is a cross-community bridge._
- **Are the 6 inferred relationships involving `collect()` (e.g. with `MiniMQTT` and `.connect()`) actually correct?**
  _`collect()` has 6 INFERRED edges - model-reasoned connections that need verification._
- **Should `test_zbaudit.py` be split into smaller, more focused modules?**
  _Cohesion score 0.07597402597402597 - nodes in this community are weakly interconnected._
- **Why does `audit()` connect `checks.py` to `main.py`, `test_zbaudit.py`?**
  _High betweenness centrality (0.024) - this node is a cross-community bridge._