@echo off
chcp 65001 >nul
title iotscan - escaneando a rede
setlocal
set "PYTHONUTF8=1"
set "PYTHONIOENCODING=utf-8"
cd /d "%~dp0"
echo Escaneando a rede local. Isso leva de 1 a 3 minutos...
echo.
"%~dp0python\python.exe" -E -s "%~dp0app\run.py" --report-dir "%~dp0relatorios" --open
echo.
echo O relatorio foi salvo na pasta "relatorios" e aberto no navegador.
pause
endlocal
