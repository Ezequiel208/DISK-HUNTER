# -*- coding: utf-8 -*-
"""
main.py - Punto de entrada de Disk Hunter.

1. Verifica que sea Windows 10/11 de 64 bits.
2. Si no tiene permisos de administrador, ofrece reiniciarse elevado (UAC).
   Con --no-admin se abre igual en modo limitado.
3. Lanza la interfaz.
"""
from __future__ import annotations

import ctypes
import platform
import sys


def _msg(text: str, title: str = "Disk Hunter", flags: int = 0x40) -> int:
    try:
        return ctypes.windll.user32.MessageBoxW(0, text, title, flags)
    except Exception:  # noqa: BLE001
        print(text)
        return 0


def main() -> None:
    if sys.platform != "win32":
        print("Disk Hunter funciona sólo en Windows 10/11.")
        sys.exit(1)
    if platform.machine().lower() not in ("amd64", "x86_64", "arm64"):
        _msg("Disk Hunter requiere Windows de 64 bits.", flags=0x10)
        sys.exit(1)

    # Nitidez en pantallas con escalado (notebooks con 125-150%)
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(2)
    except Exception:  # noqa: BLE001
        pass

    from utils import get_logger, is_admin, relaunch_as_admin
    log = get_logger()
    if not is_admin() and "--no-admin" not in sys.argv:
        # 6 = IDYES. MB_YESNO | MB_ICONQUESTION = 0x24
        r = _msg("Disk Hunter necesita permisos de administrador para limpiar Windows Update, WinSxS, "
                 "Windows.old, drivers, servicios y apps de todos los usuarios.\n\n"
                 "¿Reiniciar como administrador?\n\n(No = abrir en modo limitado)", flags=0x24)
        if r == 6 and relaunch_as_admin():
            sys.exit(0)
    log.info("Inicio (admin=%s, Windows %s)", is_admin(), platform.version())

    import gui
    gui.run()


if __name__ == "__main__":
    main()
