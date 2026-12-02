"""Confere a configuração de apoio PUBLICADA com a chave de produção embutida no programa.

Uso: python tools/check_support_live.py  (rode na pasta iot-scanner)

Baixa support.json e support.json.sig do site oficial e passa pelos mesmos passos do programa
(assinatura, JSON estrito, esquema, validade, versão), numa pasta temporária. Mostra só quais
meios ficaram habilitados e até quando a configuração vale; nunca mostra a chave Pix.
Sai com código 1 se a configuração não for aceita.
"""
from __future__ import annotations

import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from iotscan.support import SupportService, trust  # noqa: E402


def main() -> int:
    with tempfile.TemporaryDirectory() as folder:
        service = SupportService(Path(folder) / "support", spawn=lambda fn: fn())
        state = service.status()
        print("Chaves confiáveis embutidas:", ", ".join(trust.TRUSTED_KEYS) or "nenhuma")
        print("Situação:", state["state"], "-", state["reason"])
        for name, method in state["methods"].items():
            print(f"  {name}: {'habilitado' if method['enabled'] else 'desabilitado'}")
        config = service._current()
        if config:
            print("Versão da configuração:", config["config_version"])
            print("Vale até:", datetime.fromtimestamp(config["expires_at"], timezone.utc).strftime("%Y-%m-%d %H:%M UTC"))
        return 0 if state["available"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
