@echo off
rem Gera dist\iotscan.exe (arquivo unico, portatil). Rode na raiz do projeto, no Windows,
rem com Python 3.10+ instalado.  (Na nuvem foi gerado do mesmo jeito, via Wine.)
python -m pip install --upgrade pyinstaller
python -m PyInstaller --onefile --console --name iotscan --clean --noconfirm ^
  --exclude-module tkinter --exclude-module unittest --exclude-module pydoc --exclude-module sqlite3 ^
  --paths . --hidden-import iotscan.cli windows\exe_main.py
