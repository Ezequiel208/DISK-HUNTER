@echo off
chcp 65001 >nul
title Disk Hunter - Compilando DiskHunter.exe
cd /d "%~dp0"
echo ============================================================
echo  Disk Hunter - generando DiskHunter.exe
echo ============================================================
echo.

rem --- Buscar un Python compatible con PyInstaller (3.11 a 3.15).
rem     Python 3.16 todavia no es compatible con PyInstaller.
set "PY="
for %%V in (3.13 3.12 3.14 3.11 3.15) do (
    if not defined PY (
        py -%%V -c "import sys" >nul 2>&1 && set "PY=py -%%V"
    )
)
for %%V in (3.13 3.12 3.14 3.11) do (
    if not defined PY if exist "%LOCALAPPDATA%\Python\pythoncore-%%V-64\python.exe" set PY="%LOCALAPPDATA%\Python\pythoncore-%%V-64\python.exe"
)
for %%V in (313 312 314 311) do (
    if not defined PY if exist "%LOCALAPPDATA%\Programs\Python\Python%%V\python.exe" set PY="%LOCALAPPDATA%\Programs\Python\Python%%V\python.exe"
)
if not defined PY (
    echo [ERROR] No se encontro Python 3.11 a 3.15 ^(PyInstaller no soporta 3.16 todavia^).
    echo Instala uno con:  winget install Python.Python.3.13
    echo y volve a ejecutar este archivo.
    echo.
    pause
    exit /b 1
)
%PY% --version
%PY% -c "import tkinter" >nul 2>&1 || (echo [ERROR] Ese Python no tiene tkinter. Reinstalalo marcando "tcl/tk and IDLE". & pause & exit /b 1)

echo.
echo [1/3] Instalando dependencias (customtkinter, psutil, pyinstaller)...
%PY% -m pip install --upgrade pip >nul
%PY% -m pip install -r requirements.txt
if errorlevel 1 (
    echo [ERROR] Fallo la instalacion de dependencias.
    pause
    exit /b 1
)

echo.
echo [2/3] Compilando con PyInstaller (tarda 1-3 minutos)...
%PY% build.py
if errorlevel 1 (
    echo [ERROR] Fallo la compilacion. Revisa los mensajes de arriba.
    pause
    exit /b 1
)

echo.
echo [3/3] Copiando el .exe a esta carpeta...
copy /y "dist\DiskHunter.exe" "DiskHunter.exe" >nul
if exist "DiskHunter.exe" (
    echo.
    echo LISTO: %~dp0DiskHunter.exe
    explorer /select,"%~dp0DiskHunter.exe"
) else (
    echo [ERROR] No se encontro dist\DiskHunter.exe
)
echo.
pause
