@echo off
chcp 65001 >nul
title Disk Hunter - Midiendo C: (solo lectura)
cd /d "%~dp0"
set "PY="
for %%V in (3.13 3.12 3.14 3.16) do (
    if not defined PY (
        py -%%V -c "import sys" >nul 2>&1 && set "PY=py -%%V"
    )
)
if not defined PY set "PY=python"
echo Escaneando C:\ ... no se borra nada. Puede tardar unos minutos.
%PY% medir_disco.py
echo.
echo Podes cerrar esta ventana.
timeout /t 15 >nul
