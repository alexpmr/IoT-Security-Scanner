# Graph Report - iot-security-scanner  (2026-12-02)

## Corpus Check
- 58 files · ~28,030 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 6 file(s) not represented in the graph (top: .bat 4, (none) 2)

## Summary
- 846 nodes · 1780 edges · 46 communities (34 shown, 12 thin omitted)
- Extraction: 95% EXTRACTED · 5% INFERRED · 0% AMBIGUOUS · INFERRED: 92 edges (avg confidence: 0.87)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `0871c3fa`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- main.py
- test_zbaudit.py
- test_iotscan.py
- checks.py
- ports.py
- discovery.py
- config.yaml
- creds.py
- steps
- iotscan: protótipo de scanner de segurança IoT
- Auditor Zigbee (add-on do Home Assistant)
- client.py
- zigbee_auditor/CHANGELOG.md
- repository.yaml
- App
- document
- build_payload
- CLAUDE.md
- SupportDialog
- verify
- SupportService
- schema.py
- test_support_core.py
- cli.py
- crypto.py
- gui.py
- iotscan/report.py
- Store
- enabled
- properties
- properties
- suggested_amounts
- run_scan
- support_gui.py
- StrictJson
- struct
- open_path
- check_support_live.py
- config_version
- pix
- parse_arp_output
- github_sponsors
- merchant_name
- open_support

## God Nodes (most connected - your core abstractions)
1. `document()` - 35 edges
2. `Service` - 31 edges
3. `SupportService` - 30 edges
4. `SecurityError` - 24 edges
5. `MiniMQTT` - 23 edges
6. `build_payload()` - 22 edges
7. `audit()` - 20 edges
8. `TransportError` - 19 edges
9. `collect()` - 19 edges
10. `run_scan()` - 19 edges

## Surprising Connections (you probably didn't know these)
- `Referência` --references--> `key_id()`  [INFERRED]
  iot-scanner/docs/support/README.md → iot-scanner/iotscan/support/crypto.py
- `O que é diferente aqui` --references--> `build_payload()`  [INFERRED]
  iot-scanner/docs/support/README.md → iot-scanner/iotscan/support/pix.py
- `NoRedirect` --uses--> `TransportError`  [INFERRED]
  iot-scanner/iotscan/support/client.py → iot-scanner/iotscan/support/errors.py
- `SupportService` --uses--> `TransportError`  [INFERRED]
  iot-scanner/iotscan/support/service.py → iot-scanner/iotscan/support/errors.py
- `SupportService` --uses--> `SecurityError`  [INFERRED]
  iot-scanner/iotscan/support/service.py → iot-scanner/iotscan/support/errors.py

## Import Cycles
- None detected.

## Communities (46 total, 12 thin omitted)

### Community 0 - "main.py"
Cohesion: 0.08
Nodes (29): _thread(), WebTest, available(), _call(), mqtt_service(), notify(), set_sensor(), _token() (+21 more)

### Community 1 - "test_zbaudit.py"
Cohesion: 0.08
Nodes (15): enc_len(), FakeZ2M, pub(), CollectTest, DiscoveryTest, HostTest, ids(), collect() (+7 more)

### Community 2 - "test_iotscan.py"
Cohesion: 0.10
Nodes (7): load_oui_file(), normalize_mac(), VendorLookup, BasicAuthHandler, FakeMQTT, FakeTelnet, TestOUI

### Community 3 - "checks.py"
Cohesion: 0.11
Nodes (19): healthy_info(), link(), RulesTest, snap(), audit(), AuditResult, Config, _coord_fw() (+11 more)

### Community 4 - "ports.py"
Cohesion: 0.25
Nodes (7): _clean(), grab_banner(), guess_device_type(), _is_open(), PortResult, scan_host(), TestDeviceType

### Community 5 - "discovery.py"
Cohesion: 0.15
Nodes (12): Device, discover(), dev(), ensure_private(), guess_local_network(), parse_ssdp_response(), read_arp_table(), reverse_dns() (+4 more)

### Community 6 - "config.yaml"
Cohesion: 0.04
Nodes (44): arch, boot, description, hassio_api, homeassistant_api, ingress, ingress_port, name (+36 more)

### Community 7 - "creds.py"
Cohesion: 0.17
Nodes (12): audit_device(), candidate_credentials(), check_ftp(), check_http_basic(), check_mqtt_anonymous(), check_telnet(), _http_request(), is_authorized() (+4 more)

### Community 8 - "steps"
Cohesion: 0.09
Nodes (26): defaults, runs-on, steps, run, jobs, build, linux-tests, defaults (+18 more)

### Community 9 - "iotscan: protótipo de scanner de segurança IoT"
Cohesion: 0.05
Nodes (33): Backlog, Critérios de aceite do item 2, 0.1.0, 0.2.0 (não publicada), Changelog do iotscan, Comportamento, Dependências, O que é diferente aqui (+25 more)

### Community 10 - "Auditor Zigbee (add-on do Home Assistant)"
Cohesion: 0.20
Nodes (8): Auditor Zigbee (add-on do Home Assistant), Instalar (add-on local), Rodar no PC, sem instalar no HA, Testes, Auditor Zigbee, O que não dá para checar pelo MQTT, O que é verificado, Opções

### Community 11 - "client.py"
Cohesion: 0.09
Nodes (7): fetch(), NoRedirect, _open(), tls_context(), Client, Response, main()

### Community 12 - "zigbee_auditor/CHANGELOG.md"
Cohesion: 0.40
Nodes (4): 0.1.0, 0.1.1, 0.1.2, 0.1.3

### Community 16 - "document"
Cohesion: 0.12
Nodes (6): TransportError, ConfigSchema, document(), encode(), FakeServer, Service

### Community 17 - "build_payload"
Cohesion: 0.08
Nodes (18): build_payload(), _cnpj(), _cpf(), crc16(), format_amount(), key_type(), merchant_text(), parse_amount() (+10 more)

### Community 19 - "SupportDialog"
Cohesion: 0.10
Nodes (5): SupportDialog, validate(), Urls, signed_service(), Window

### Community 20 - "verify"
Cohesion: 0.14
Nodes (5): key_id(), verify(), Signature, TestKey, TrustAnchors

### Community 22 - "schema.py"
Cohesion: 0.18
Nodes (12): SecurityError, SupportError, _depth(), _link(), _object(), _pairs(), parse_strict(), _pix() (+4 more)

### Community 23 - "test_support_core.py"
Cohesion: 0.11
Nodes (4): money(), DialogTexts, Isolation, Money

### Community 24 - "cli.py"
Cohesion: 0.20
Nodes (4): main(), parse_args(), base_dir(), interactive()

### Community 25 - "crypto.py"
Cohesion: 0.19
Nodes (4): build_signature_file(), decode_public_key(), fingerprint(), parse_signature_file()

### Community 26 - "gui.py"
Cohesion: 0.18
Nodes (4): main(), parse_authorized(), summarize(), TestGuiHelpers

### Community 27 - "iotscan/report.py"
Cohesion: 0.26
Nodes (7): build_findings(), device_to_dict(), print_table(), risk_level(), to_html(), to_json(), save_reports()

### Community 28 - "Store"
Cohesion: 0.22
Nodes (3): atomic_write(), default_state(), Store

### Community 29 - "enabled"
Cohesion: 0.18
Nodes (12): additionalProperties, properties, required, type, description, type, properties, buy_me_a_coffee (+4 more)

### Community 30 - "properties"
Cohesion: 0.18
Nodes (11): description, pattern, type, description, pattern, type, properties, expires_at (+3 more)

### Community 31 - "properties"
Cohesion: 0.20
Nodes (10): const, description, maxLength, type, maxLength, type, properties, currency (+2 more)

### Community 32 - "suggested_amounts"
Cohesion: 0.20
Nodes (10): maximum, minimum, type, suggested_amounts, description, items, maxItems, minItems (+2 more)

### Community 33 - "run_scan"
Cohesion: 0.22
Nodes (4): now(), run_scan(), serve(), TestIntegration

### Community 36 - "struct"
Cohesion: 0.43
Nodes (4): _encode_name(), mdns_discover(), parse_mdns_ptrs(), _read_name()

### Community 39 - "config_version"
Cohesion: 0.40
Nodes (5): description, maximum, minimum, type, config_version

### Community 40 - "pix"
Cohesion: 0.40
Nodes (5): additionalProperties, description, required, type, pix

### Community 42 - "github_sponsors"
Cohesion: 0.50
Nodes (4): additionalProperties, required, type, github_sponsors

### Community 43 - "merchant_name"
Cohesion: 0.50
Nodes (4): description, maxLength, type, merchant_name

## Knowledge Gaps
- **12 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `properties` connect `properties` to `config_version`, `pix`, `iotscan: protótipo de scanner de segurança IoT`, `github_sponsors`, `enabled`?**
  _High betweenness centrality (0.119) - this node is a cross-community bridge._
- **Are the 3 inferred relationships involving `SupportService` (e.g. with `SecurityError` and `TransportError`) actually correct?**
  _`SupportService` has 3 INFERRED edges - model-reasoned connections that need verification._
- **Should `main.py` be split into smaller, more focused modules?**
  _Cohesion score 0.0777323202805377 - nodes in this community are weakly interconnected._
- **Why does `key_id()` connect `verify` to `iotscan: protótipo de scanner de segurança IoT`, `SupportDialog`, `crypto.py`?**
  _High betweenness centrality (0.108) - this node is a cross-community bridge._
- **Are the 3 inferred relationships involving `MiniMQTT` (e.g. with `CollectTest` and `collect()`) actually correct?**
  _`MiniMQTT` has 3 INFERRED edges - model-reasoned connections that need verification._
- **Should `test_zbaudit.py` be split into smaller, more focused modules?**
  _Cohesion score 0.07811447811447811 - nodes in this community are weakly interconnected._
- **Should `test_iotscan.py` be split into smaller, more focused modules?**
  _Cohesion score 0.10317460317460317 - nodes in this community are weakly interconnected._