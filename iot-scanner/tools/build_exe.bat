@echo off
rem Gera dist\iotscan.exe (linha de comando/menu) e dist\iotscan-gui.exe (janela).
rem Rode na raiz do iot-scanner, no Windows, com Python 3.10+ (com tkinter) instalado.
python -m pip install --upgrade pyinstaller
python -m PyInstaller --onefile --console --name iotscan --clean --noconfirm ^
  --exclude-module tkinter --exclude-module unittest --exclude-module pydoc --exclude-module sqlite3 ^
  --paths . --hidden-import iotscan.cli windows\exe_main.py
python -m PyInstaller --onefile --windowed --name iotscan-gui --clean --noconfirm ^
  --exclude-module unittest --exclude-module pydoc --exclude-module sqlite3 ^
  --paths . --hidden-import iotscan.gui windows\gui_main.py
