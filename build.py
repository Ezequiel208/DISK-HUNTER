# -*- coding: utf-8 -*-
"""
build.py - Genera DiskHunter.exe portable con PyInstaller.

Uso (en Windows, desde esta carpeta):
    py -m pip install -r requirements.txt
    py build.py

El .exe queda en dist\\DiskHunter.exe. Pide UAC al abrirse (manifest
requireAdministrator) y no necesita Python instalado.
"""
import os
import shutil
import subprocess
import sys

import customtkinter

HERE = os.path.dirname(os.path.abspath(__file__))
SEP = ";" if os.name == "nt" else ":"


def main():
    ctk_dir = os.path.dirname(customtkinter.__file__)
    for d in ("build", "dist"):
        shutil.rmtree(os.path.join(HERE, d), ignore_errors=True)
    args = [
        sys.executable, "-m", "PyInstaller",
        "--noconfirm", "--clean", "--onefile", "--windowed",
        "--name", "DiskHunter",
        "--uac-admin",                                   # pide administrador al abrir
        "--add-data", f"{os.path.join(HERE, 'config')}{SEP}config",
        "--add-data", f"{ctk_dir}{SEP}customtkinter",    # temas y fuentes de CustomTkinter
        "--hidden-import", "psutil",
        "--collect-submodules", "customtkinter",
        os.path.join(HERE, "main.py"),
    ]
    icon = os.path.join(HERE, "icon.ico")
    if os.path.exists(icon):  # opcional: poné un icon.ico en esta carpeta
        args[-1:-1] = ["--icon", icon]
    print("Ejecutando:", " ".join(args))
    subprocess.check_call(args, cwd=HERE)
    print("\nListo: dist\\DiskHunter.exe")


if __name__ == "__main__":
    main()
