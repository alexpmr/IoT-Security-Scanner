# IoT Security Scanner

Ferramentas defensivas para auditar a segurança de dispositivos e redes IoT da sua própria casa.

| Pasta | O que é |
|---|---|
| [`iot-scanner/`](iot-scanner/) | `iotscan`: scanner da rede local (descoberta, fabricante, portas, senhas de fábrica opcionais). Python 3.10+, só biblioteca padrão no scanner (a tela ♥ Apoie o projeto usa `cryptography` e `segno`). Inclui o build portátil para Windows. |
| [`zigbee-auditor/`](zigbee-auditor/) | Add-on do Home Assistant que audita a rede Zigbee via Zigbee2MQTT. |
| [`BACKLOG.md`](BACKLOG.md) | Backlog do projeto. |
| [`graphify-out/`](graphify-out/) | Mapa do código gerado pelo [graphify](https://pypi.org/project/graphifyy/): `graph.html` (grafo interativo), `GRAPH_REPORT.md` (resumo) e `graph.json`. |

## Testes

```bash
cd iot-scanner && python3 -m unittest discover -s tests -t .
cd zigbee-auditor/zigbee_auditor/app && python3 -m unittest discover -s tests -t .
```

## Mapa do código (graphify)

```bash
pip install graphifyy
graphify update .        # atualiza o grafo depois de mudar o código (sem LLM, sem custo)
graphify query "como o scanner testa senhas padrão?"
```

Abra `graphify-out/graph.html` no navegador para navegar pelo grafo.
O `CLAUDE.md` e o `.claude/settings.json` fazem o Claude Code consultar o grafo antes de buscar no código.
Para atualizar o grafo automaticamente a cada commit, rode `graphify hook install` no seu clone.
