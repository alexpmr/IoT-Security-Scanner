@echo off
chcp 65001 >nul
title iotscan - teste de senhas padrao
setlocal
set "PYTHONUTF8=1"
set "PYTHONIOENCODING=utf-8"
cd /d "%~dp0"
echo ATENCAO: este modo tenta entrar nos dispositivos com senhas de fabrica.
echo Use somente em equipamentos seus ou com autorizacao do dono.
echo.
"%~dp0python\python.exe" -E -s "%~dp0app\run.py" --ask-authorized --report-dir "%~dp0relatorios" --open
echo.
pause
endlocal
