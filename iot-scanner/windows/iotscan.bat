@echo off
rem Linha de comando completa. Exemplo: iotscan.bat -n 192.168.0.0/24 --html r.html
setlocal
set "PYTHONUTF8=1"
set "PYTHONIOENCODING=utf-8"
"%~dp0python\python.exe" -E -s "%~dp0app\run.py" %*
endlocal
