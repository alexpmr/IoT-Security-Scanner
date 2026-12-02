# iotscan: protótipo de scanner de segurança IoT

Ferramenta **defensiva** para auditar a sua própria rede doméstica ou de laboratório.
O scanner usa só a biblioteca padrão do Python 3.10+. A tela ♥ Apoie o projeto da
interface gráfica usa `cryptography` e `segno` (`pip install -r requirements.txt`).

## O que ela faz

1. **Descobre dispositivos** na faixa privada (ex. `192.168.0.0/24`):
   sondagem TCP rápida, tabela ARP do sistema, SSDP/UPnP e mDNS/DNS-SD, DNS reverso.
2. **Identifica o fabricante** pelo prefixo OUI do MAC (tabela embutida com marcas IoT
   comuns; use `--oui-file oui.txt` com a lista do IEEE para cobertura total) e
   detecta MAC aleatório.
3. **Mapeia serviços**: varre ~20 portas típicas de IoT (Telnet, RTSP, MQTT, TR-069,
   painéis web, DVR...), lê banners (`Server:`, realm de autenticação) e estima o
   tipo de dispositivo (câmera, tomada inteligente, hub, mídia...).
4. **Marca riscos**: cada porta aberta vira um achado com severidade e como corrigir.
5. **Credenciais padrão (opcional)**: testa uma lista curta de senhas de fábrica
   públicas em HTTP Basic, Telnet e FTP, e se o MQTT aceita conexão anônima.

## Uso

```bash
cd iot-scanner
python3 -m iotscan                         # detecta a sub-rede /24 e varre
python3 -m iotscan -n 192.168.0.0/24 --html relatorio.html --json relatorio.json
python3 -m iotscan --hosts 192.168.0.40 192.168.0.41     # só alguns IPs

# Credenciais padrão: SÓ em hosts seus e explicitamente autorizados
python3 -m iotscan -n 192.168.0.0/24 --check-creds --authorized 192.168.0.40 192.168.0.64/28
```

No Linux/macOS, rode antes um `ping` de broadcast ou deixe a varredura rodar uma vez
para o ARP ficar completo; sem privilégios de root a ferramenta não envia ARP direto.

## Interface gráfica

```bash
python3 -m iotscan.gui        # precisa do tkinter (já vem no Python do python.org)
```

Uma janela com o campo da rede (já preenchido com a sua sub-rede), o botão **Escanear**,
a opção de testar senhas de fábrica só nos IPs digitados, a lista de dispositivos colorida
por risco e, embaixo, o que corrigir em cada um. O relatório HTML/JSON é salvo na pasta
`relatorios` (ao lado do .exe) e abre no navegador com um clique.
No Windows, use o `iotscan-gui.exe` (veja abaixo).

![Interface gráfica com dados de exemplo](docs/interface-grafica.png)

### ♥ Apoie o projeto

O botão **♥ Apoie o projeto**, no alto da janela, abre a tela de contribuição voluntária
(Pix, Buy Me a Coffee e GitHub Sponsors). O scanner é e continua 100% gratuito, sem
publicidade e sem nenhuma função reservada a quem contribui. Nada é consultado na internet
até você abrir essa tela, e só aparecem meios de uma configuração assinada pelo mantenedor.
O código Pix e o QR Code são gerados no seu computador; confira sempre o nome do beneficiário
no aplicativo do seu banco. Detalhes em [`docs/support/README.md`](docs/support/README.md).

## Travas de segurança

* Recusa faixas públicas e redes maiores que /20.
* `--check-creds` não roda sem `--authorized`; hosts fora da lista são pulados e listados.
* Pede para digitar `SIM` antes de qualquer tentativa de login (`--yes` pula, para uso em script).
  Na interface gráfica, mostra os IPs e pede confirmação (o padrão é "Não").
* No máximo 8 tentativas por serviço, com 0,5 s entre elas.

## Testes

```bash
pip install -r requirements.txt   # só para os testes da tela Apoie o projeto
python3 -m unittest discover -s tests -t .
```

Os testes sobem servidores falsos em `127.0.0.1` (câmera HTTP com `admin:admin`,
Telnet com `root:root`, broker MQTT anônimo) e confirmam que o scanner os detecta.

## Estrutura

| Arquivo | Função |
|---|---|
| `iotscan/discovery.py` | varredura, ARP, SSDP, mDNS |
| `iotscan/oui.py` | fabricante pelo MAC |
| `iotscan/ports.py` | portas, banners, tipo de dispositivo |
| `iotscan/creds.py` | verificação opcional de credenciais padrão |
| `iotscan/report.py` | tabela, JSON e HTML |
| `iotscan/scan.py` | orquestra a varredura (usado pela linha de comando e pela janela) |
| `iotscan/cli.py` | linha de comando |
| `iotscan/gui.py` | interface gráfica (tkinter) |
| `iotscan/support/`, `iotscan/support_gui.py` | tela ♥ Apoie o projeto (PT2VHF Support) |

## Próximos passos sugeridos

* Portas UDP (CoAP 5683, SNMP 161 com community `public`).
* Ler o XML de descrição UPnP (`LOCATION`) para modelo e versão de firmware.
* Cruzar banner/firmware com CVEs conhecidas (NVD).
* Modo contínuo que avisa quando um dispositivo novo aparece na rede.

## Versão portátil para Windows

`python3 tools/build_windows.py` gera `dist/iotscan-windows-x64.zip`: Python 3.13 oficial
(pacote NuGet da Python Software Foundation) + o iotscan + atalhos `.bat`. Basta extrair
e dar dois cliques em `1 - Escanear rede.bat`. Veja `windows/LEIA-ME.txt`.

### iotscan.exe (arquivo único)

`iotscan.exe` roda sem instalar nada. Com dois cliques mostra um menu (escanear /
escanear e testar senhas) e salva os relatórios na pasta `relatorios` ao lado do .exe.
No Prompt aceita as mesmas opções: `iotscan.exe -n 192.168.0.0/24 --html r.html`.
Para gerar de novo no Windows: `tools\build_exe.bat` (PyInstaller).

### iotscan-gui.exe (janela)

Mesmo scanner, em uma janela: dois cliques, confira a rede e clique em **Escanear**.
`tools\build_exe.bat` gera os dois .exe. O GitHub Actions
(`.github/workflows/iotscan-windows.yml`) roda os testes no Windows e gera
`iotscan.exe` e `iotscan-gui.exe` a cada push; baixe em *Actions > iotscan Windows exe >
Artifacts*.
