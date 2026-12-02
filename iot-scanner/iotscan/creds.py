"""Verificação OPCIONAL de credenciais padrão de fábrica.

Regras de segurança embutidas:
  * só roda com --check-creds E com o host dentro de --authorized;
  * pede confirmação interativa (a menos que --yes seja passado);
  * no máximo MAX_ATTEMPTS_PER_SERVICE tentativas por serviço, com pausa entre elas,
    para não travar contas nem derrubar dispositivos frágeis;
  * a lista é curta e pública (padrões de fábrica documentados), não um dicionário.
Use apenas em dispositivos seus ou com autorização por escrito do dono.
"""
from __future__ import annotations

import base64
import ftplib
import ipaddress
import socket
import time

MAX_ATTEMPTS_PER_SERVICE = 8
DELAY_BETWEEN_ATTEMPTS = 0.5

# Pares (usuário, senha) de fábrica amplamente documentados.
DEFAULT_CREDENTIALS: list[tuple[str, str]] = [
    ("admin", "admin"),
    ("admin", ""),
    ("admin", "password"),
    ("admin", "12345"),
    ("admin", "1234"),
    ("root", "root"),
    ("root", ""),
    ("user", "user"),
]

# Padrões específicos por fabricante (testados antes dos genéricos).
VENDOR_CREDENTIALS: dict[str, list[tuple[str, str]]] = {
    "hikvision": [("admin", "12345")],
    "dahua": [("admin", "admin"), ("888888", "888888")],
    "raspberry": [("pi", "raspberry")],
    "axis": [("root", "pass")],
    "ubiquiti": [("ubnt", "ubnt")],
}


def is_authorized(ip: str, authorized: list[str]) -> bool:
    addr = ipaddress.ip_address(ip)
    for item in authorized:
        try:
            if addr in ipaddress.ip_network(item, strict=False):
                return True
        except ValueError:
            continue
    return False


def candidate_credentials(vendor: str | None) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    v = (vendor or "").lower()
    for key, creds in VENDOR_CREDENTIALS.items():
        if key in v:
            out.extend(creds)
    for c in DEFAULT_CREDENTIALS:
        if c not in out:
            out.append(c)
    return out[:MAX_ATTEMPTS_PER_SERVICE]


# ------------------------------------------------------------------ HTTP Basic
def _http_request(ip: str, port: int, auth: str | None, timeout: float) -> int | None:
    import http.client
    import ssl

    if port in (443, 8443):
        ctx = ssl._create_unverified_context()
        conn = http.client.HTTPSConnection(ip, port, timeout=timeout, context=ctx)
    else:
        conn = http.client.HTTPConnection(ip, port, timeout=timeout)
    headers = {"User-Agent": "iotscan/0.1 (auditoria local)"}
    if auth:
        headers["Authorization"] = "Basic " + base64.b64encode(auth.encode()).decode()
    try:
        conn.request("GET", "/", headers=headers)
        return conn.getresponse().status
    except (OSError, http.client.HTTPException):
        return None
    finally:
        conn.close()


def check_http_basic(ip: str, port: int, creds, timeout: float = 4.0):
    """Só testa se a raiz responde 401 (autenticação Basic/Digest exigida)."""
    if _http_request(ip, port, None, timeout) != 401:
        return None
    for user, pwd in creds:
        status = _http_request(ip, port, f"{user}:{pwd}", timeout)
        if status is not None and 200 <= status < 400:
            return user, pwd
        time.sleep(DELAY_BETWEEN_ATTEMPTS)
    return None


# ------------------------------------------------------------------ Telnet
IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240


def _telnet_read(sock: socket.socket, timeout: float) -> str:
    """Lê dados, recusando qualquer negociação de opção Telnet."""
    sock.settimeout(timeout)
    buf = bytearray()
    try:
        data = sock.recv(4096)
    except OSError:
        return ""
    i = 0
    while i < len(data):
        b = data[i]
        if b == IAC and i + 1 < len(data):
            cmd = data[i + 1]
            if cmd in (DO, DONT, WILL, WONT) and i + 2 < len(data):
                opt = data[i + 2]
                reply = WONT if cmd in (DO, DONT) else DONT
                try:
                    sock.sendall(bytes([IAC, reply, opt]))
                except OSError:
                    pass
                i += 3
                continue
            if cmd == SB:
                end = data.find(bytes([IAC, SE]), i)
                i = end + 2 if end != -1 else len(data)
                continue
            i += 2
            continue
        buf.append(b)
        i += 1
    return buf.decode(errors="replace")


def _telnet_until(sock, words, timeout=5.0) -> str:
    text, end = "", time.time() + timeout
    while time.time() < end:
        chunk = _telnet_read(sock, 1.0)
        text += chunk
        if any(w in text.lower() for w in words):
            break
    return text


def check_telnet(ip: str, port: int, creds, timeout: float = 5.0):
    for user, pwd in creds:
        try:
            with socket.create_connection((ip, port), timeout=timeout) as s:
                if not any(w in _telnet_until(s, ("login", "username", "user name")).lower()
                           for w in ("login", "username", "user name")):
                    return None  # sem prompt reconhecível: não insiste
                s.sendall(user.encode() + b"\r\n")
                _telnet_until(s, ("password",))
                s.sendall(pwd.encode() + b"\r\n")
                reply = _telnet_until(s, ("incorrect", "failed", "invalid", "login", "#", "$", ">"), 6.0)
                low = reply.lower()
                if not any(w in low for w in ("incorrect", "failed", "invalid", "denied", "login")) \
                        and any(p in reply for p in ("#", "$", ">")):
                    return user, pwd
        except OSError:
            return None
        time.sleep(DELAY_BETWEEN_ATTEMPTS)
    return None


# ------------------------------------------------------------------ FTP
def check_ftp(ip: str, port: int, creds, timeout: float = 5.0):
    for user, pwd in [("anonymous", "iotscan@local")] + list(creds):
        try:
            ftp = ftplib.FTP()
            ftp.connect(ip, port, timeout=timeout)
            ftp.login(user, pwd)
            ftp.quit()
            return user, pwd
        except ftplib.error_perm:
            time.sleep(DELAY_BETWEEN_ATTEMPTS)
        except (OSError, ftplib.Error, EOFError):
            return None
    return None


# ------------------------------------------------------------------ MQTT
def mqtt_connect_packet(client_id: str = "iotscan") -> bytes:
    cid = client_id.encode()
    var = b"\x00\x04MQTT\x04\x02\x00\x1e"  # protocolo 3.1.1, clean session, keepalive 30s
    payload = len(cid).to_bytes(2, "big") + cid
    body = var + payload
    return b"\x10" + bytes([len(body)]) + body


def check_mqtt_anonymous(ip: str, port: int = 1883, timeout: float = 4.0) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.sendall(mqtt_connect_packet())
            resp = s.recv(4)
            s.sendall(b"\xe0\x00")  # DISCONNECT
            return len(resp) == 4 and resp[0] == 0x20 and resp[3] == 0
    except OSError:
        return False


# ------------------------------------------------------------------ orquestração
def audit_device(device, log=print) -> list[dict]:
    findings = []
    creds = candidate_credentials(device.vendor)
    for p in device.open_ports:
        found = None
        if p.service in ("http", "https", "http-alt", "http-proxy", "https-alt", "upnp/http"):
            found = check_http_basic(device.ip, p.port, creds)
        elif p.service in ("telnet", "telnet-alt"):
            found = check_telnet(device.ip, p.port, creds)
        elif p.service == "ftp":
            found = check_ftp(device.ip, p.port, creds)
        elif p.service == "mqtt" and check_mqtt_anonymous(device.ip, p.port):
            findings.append({
                "severity": "crítica", "port": p.port,
                "title": "Broker MQTT aceita conexão anônima",
                "fix": "Exija usuário/senha e TLS (porta 8883) no broker.",
            })
            continue
        if found:
            user, pwd = found
            findings.append({
                "severity": "crítica", "port": p.port,
                "title": f"Credencial padrão aceita em {p.service}: usuário '{user}', "
                         f"senha {'vazia' if not pwd else repr(pwd)}",
                "fix": "Troque a senha agora e, se possível, desative este serviço.",
            })
            log(f"    [!] {device.ip}:{p.port} aceitou credencial padrão")
    return findings
