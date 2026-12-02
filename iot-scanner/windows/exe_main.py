"""Ponto de entrada do iotscan.exe.

Com argumentos, funciona igual à linha de comando (iotscan.exe --help).
Com dois cliques (sem argumentos), mostra um menu simples e, no fim, espera Enter
para a janela não fechar antes de você ler o resultado.
"""
import os
import sys
from pathlib import Path

from iotscan.cli import main

MENU = """
 iotscan - scanner de segurança IoT para a sua rede
 ===================================================
  1) Escanear a rede local
  2) Escanear e testar senhas de fábrica (só nos IPs que você autorizar)
  3) Sair
"""


def base_dir() -> Path:
    # Pasta do .exe (não a pasta temporária do PyInstaller)
    return Path(sys.executable).parent if getattr(sys, "frozen", False) else Path.cwd()


def interactive() -> int:
    if os.name == "nt":
        os.system("")  # ativa sequências ANSI e acentos no console
    print(MENU)
    choice = input(" Escolha 1, 2 ou 3: ").strip()
    reports = str(base_dir() / "relatorios")
    if choice == "1":
        args = ["--report-dir", reports, "--open"]
    elif choice == "2":
        print("\n ATENÇÃO: use somente em equipamentos seus ou com autorização do dono.\n")
        args = ["--ask-authorized", "--report-dir", reports, "--open"]
    else:
        return 0
    print("\n Escaneando. Isso leva de 1 a 3 minutos...\n")
    code = main(args)
    print(f"\n Relatórios salvos em: {reports}")
    return code


if __name__ == "__main__":
    if len(sys.argv) > 1:
        raise SystemExit(main())
    try:
        rc = interactive()
    except KeyboardInterrupt:
        rc = 130
    except Exception as exc:  # mostra o erro em vez de fechar a janela
        print(f"\n Erro: {exc}")
        rc = 1
    input("\n Pressione Enter para sair...")
    raise SystemExit(rc)
