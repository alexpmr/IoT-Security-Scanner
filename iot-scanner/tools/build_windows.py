"""Monta a versão portátil para Windows (roda em Linux, macOS ou Windows).

Baixa o pacote NuGet oficial "python" (Python Software Foundation), que traz um
Python completo para Windows x64, remove o que não é usado e junta com o iotscan.

    python3 tools/build_windows.py            # gera dist/iotscan-windows-x64.zip
"""
import io
import shutil
import sys
import urllib.request
import zipfile
from pathlib import Path

PY_VERSION = "3.13.17"
NUPKG = f"https://api.nuget.org/v3-flatcontainer/python/{PY_VERSION}/python.{PY_VERSION}.nupkg"
ROOT = Path(__file__).resolve().parent.parent
NAME = "iotscan-windows-x64"
DROP_LIB = {"test", "idlelib", "tkinter", "turtledemo", "ensurepip", "lib2to3",
            "pydoc_data", "venv", "site-packages"}


def main(nupkg_path=None):
    data = Path(nupkg_path).read_bytes() if nupkg_path else urllib.request.urlopen(NUPKG).read()
    dist = ROOT / "dist"
    stage = dist / NAME
    shutil.rmtree(stage, ignore_errors=True)
    (stage / "python").mkdir(parents=True)
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for info in z.infolist():
            if not info.filename.startswith("tools/") or info.is_dir():
                continue
            rel = Path(info.filename[len("tools/"):])
            parts = rel.parts
            if parts[0] in ("include", "libs"):
                continue
            if parts[0] == "Lib" and len(parts) > 1 and parts[1] in DROP_LIB:
                continue
            if "__pycache__" in parts or rel.name.startswith("_tkinter") or rel.name.startswith("tcl"):
                continue
            out = stage / "python" / rel
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_bytes(z.read(info))

    app = stage / "app"
    shutil.copytree(ROOT / "iotscan", app / "iotscan",
                    ignore=shutil.ignore_patterns("__pycache__"))
    win = ROOT / "windows"
    shutil.copy(win / "run.py", app / "run.py")
    for f in win.iterdir():
        if f.suffix in (".bat", ".txt"):
            text = f.read_text(encoding="utf-8").replace("\r\n", "\n").replace("\n", "\r\n")
            (stage / f.name).write_bytes(text.encode("utf-8"))
    shutil.copy(ROOT / "README.md", stage / "README.md")

    zpath = dist / f"{NAME}.zip"
    with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for f in sorted(stage.rglob("*")):
            if f.is_file():
                z.write(f, Path(NAME) / f.relative_to(stage))
    print(f"Gerado: {zpath} ({zpath.stat().st_size / 1e6:.1f} MB)")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else None)
