# Graph Report - iot-security-scanner  (2026-12-02)

## Corpus Check
- 31 files · ~13,168 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 5 file(s) not represented in the graph (top: .bat 4, (none) 1)

## Summary
- 362 nodes · 767 edges · 15 communities (12 shown, 3 thin omitted)
- Extraction: 95% EXTRACTED · 5% INFERRED · 0% AMBIGUOUS · INFERRED: 37 edges (avg confidence: 0.89)
- Token cost: 0 input · 0 output

## Community Hubs (Navigation)
- main.py
- test_zbaudit.py
- main
- checks.py
- test_iotscan.py
- discovery.py
- config.yaml
- creds.py
- schema
- iotscan: protótipo de scanner de segurança IoT
- Auditor Zigbee (add-on do Home Assistant)
- build_windows.py
- CHANGELOG.md
- repository.yaml

## God Nodes (most connected - your core abstractions)
1. `main()` - 24 edges
2. `MiniMQTT` - 23 edges
3. `audit()` - 20 edges
4. `collect()` - 19 edges
5. `FakeZ2M` - 16 edges
6. `run_cli()` - 15 edges
7. `options` - 15 edges
8. `schema` - 15 edges
9. `Auditor` - 14 edges
10. `make_handler()` - 13 edges

## Surprising Connections (you probably didn't know these)
- `TestIntegration` --uses--> `Device`  [INFERRED]
  iot-scanner/tests/test_iotscan.py → iot-scanner/iotscan/discovery.py
- `Auditor` --uses--> `Config`  [INFERRED]
  zigbee-auditor/zigbee_auditor/app/zbaudit/main.py → zigbee-auditor/zigbee_auditor/app/zbaudit/checks.py
- `run_cli()` --uses--> `Config`  [INFERRED]
  zigbee-auditor/zigbee_auditor/app/zbaudit/main.py → zigbee-auditor/zigbee_auditor/app/zbaudit/checks.py
- `Auditor` --uses--> `MiniMQTT`  [INFERRED]
  zigbee-auditor/zigbee_auditor/app/zbaudit/main.py → zigbee-auditor/zigbee_auditor/app/zbaudit/mqtt.py
- `Auditor` --uses--> `MQTTError`  [INFERRED]
  zigbee-auditor/zigbee_auditor/app/zbaudit/main.py → zigbee-auditor/zigbee_auditor/app/zbaudit/mqtt.py

## Import Cycles
- None detected.

## Communities (15 total, 3 thin omitted)

### Community 0 - "main.py"
Cohesion: 0.07
Nodes (30): enc_len(), pub(), WebTest, available(), _call(), mqtt_service(), notify(), set_sensor() (+22 more)

### Community 1 - "test_zbaudit.py"
Cohesion: 0.08
Nodes (13): FakeZ2M, CollectTest, DiscoveryTest, HostTest, ids(), collect(), Collector, _json() (+5 more)

### Community 2 - "main"
Cohesion: 0.09
Nodes (15): main(), parse_args(), load_oui_file(), normalize_mac(), VendorLookup, build_findings(), device_to_dict(), now() (+7 more)

### Community 3 - "checks.py"
Cohesion: 0.10
Nodes (19): healthy_info(), link(), RulesTest, snap(), audit(), AuditResult, Config, _coord_fw() (+11 more)

### Community 4 - "test_iotscan.py"
Cohesion: 0.09
Nodes (12): _clean(), grab_banner(), guess_device_type(), _is_open(), PortResult, scan_host(), BasicAuthHandler, FakeMQTT (+4 more)

### Community 5 - "discovery.py"
Cohesion: 0.12
Nodes (17): Device, discover(), dev(), _encode_name(), ensure_private(), guess_local_network(), mdns_discover(), parse_arp_output() (+9 more)

### Community 6 - "config.yaml"
Cohesion: 0.07
Nodes (29): arch, boot, description, hassio_api, homeassistant_api, ingress, ingress_port, name (+21 more)

### Community 7 - "creds.py"
Cohesion: 0.16
Nodes (12): audit_device(), candidate_credentials(), check_ftp(), check_http_basic(), check_mqtt_anonymous(), check_telnet(), _http_request(), is_authorized() (+4 more)

### Community 8 - "schema"
Cohesion: 0.13
Nodes (15): schema, base_topic, known_devices, lqi_warning, max_children, mqtt_host, mqtt_password, mqtt_port (+7 more)

### Community 9 - "iotscan: protótipo de scanner de segurança IoT"
Cohesion: 0.20
Nodes (9): Estrutura, iotscan.exe (arquivo único), iotscan: protótipo de scanner de segurança IoT, O que ela faz, Próximos passos sugeridos, Testes, Travas de segurança, Uso (+1 more)

### Community 10 - "Auditor Zigbee (add-on do Home Assistant)"
Cohesion: 0.20
Nodes (8): Auditor Zigbee (add-on do Home Assistant), Instalar (add-on local), Rodar no PC, sem instalar no HA, Testes, Auditor Zigbee, O que não dá para checar pelo MQTT, O que é verificado, Opções

### Community 12 - "CHANGELOG.md"
Cohesion: 0.40
Nodes (4): 0.1.0, 0.1.1, 0.1.2, 0.1.3

## Knowledge Gaps
- **3 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `MiniMQTT` connect `test_zbaudit.py` to `main.py`?**
  _High betweenness centrality (0.039) - this node is a cross-community bridge._
- **Are the 3 inferred relationships involving `MiniMQTT` (e.g. with `CollectTest` and `collect()`) actually correct?**
  _`MiniMQTT` has 3 INFERRED edges - model-reasoned connections that need verification._
- **Should `main.py` be split into smaller, more focused modules?**
  _Cohesion score 0.07377049180327869 - nodes in this community are weakly interconnected._
- **Why does `audit()` connect `checks.py` to `main.py`, `test_zbaudit.py`?**
  _High betweenness centrality (0.031) - this node is a cross-community bridge._
- **Are the 6 inferred relationships involving `collect()` (e.g. with `MiniMQTT` and `.connect()`) actually correct?**
  _`collect()` has 6 INFERRED edges - model-reasoned connections that need verification._
- **Should `test_zbaudit.py` be split into smaller, more focused modules?**
  _Cohesion score 0.08295625942684766 - nodes in this community are weakly interconnected._
- **Why does `main()` connect `main` to `test_iotscan.py`, `discovery.py`, `creds.py`?**
  _High betweenness centrality (0.028) - this node is a cross-community bridge._