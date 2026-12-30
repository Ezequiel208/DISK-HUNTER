# -*- coding: utf-8 -*-
"""
utils.py - Funciones auxiliares de Disk Hunter.

Acá vive todo lo que usan varios módulos: tamaños legibles, ejecución de
PowerShell/comandos sin ventana, chequeo de administrador, rutas especiales,
tamaño de carpetas, registro (log) y persistencia de historial.
"""
from __future__ import annotations

import ctypes
import datetime as _dt
import json
import logging
import os
import subprocess
import sys
import threading
from pathlib import Path

IS_WINDOWS = os.name == "nt"

# Atributo de punto de reanálisis (junctions / symlinks). Hay que saltearlos
# siempre: si no, una junction tipo "Documents and Settings" duplica tamaños.
FILE_ATTRIBUTE_REPARSE_POINT = 0x400

# Flag para que subprocess no abra ventanas de consola en el .exe
CREATE_NO_WINDOW = 0x08000000 if IS_WINDOWS else 0


# --------------------------------------------------------------------------
# Rutas de la aplicación
# --------------------------------------------------------------------------
def app_dir() -> Path:
    """Carpeta donde está el programa (sirve tanto en .py como en .exe)."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).parent
    return Path(__file__).resolve().parent


def resource_dir() -> Path:
    """Carpeta de recursos empaquetados (PyInstaller usa _MEIPASS)."""
    base = getattr(sys, "_MEIPASS", None)
    return Path(base) if base else app_dir()


def data_dir() -> Path:
    """Carpeta de datos persistentes: historial, reportes, logs, backups."""
    root = os.environ.get("PROGRAMDATA") or str(app_dir())
    d = Path(root) / "DiskHunter"
    d.mkdir(parents=True, exist_ok=True)
    for sub in ("reports", "logs", "backups"):
        (d / sub).mkdir(exist_ok=True)
    return d


def quarantine_dir(drive: str = "C:\\") -> Path:
    """
    La cuarentena va en la MISMA unidad que lo que se limpia: así mover es
    un rename instantáneo (no copia gigas). Ojo: el espacio recién se libera
    cuando se vacía la cuarentena.
    """
    d = Path(drive) / "DiskHunter_Cuarentena"
    d.mkdir(parents=True, exist_ok=True)
    if IS_WINDOWS:
        try:  # Oculta la carpeta para que no moleste
            ctypes.windll.kernel32.SetFileAttributesW(str(d), 0x02)
        except Exception:
            pass
    return d


# --------------------------------------------------------------------------
# Logging
# --------------------------------------------------------------------------
_logger = None


def get_logger() -> logging.Logger:
    global _logger
    if _logger:
        return _logger
    _logger = logging.getLogger("DiskHunter")
    _logger.setLevel(logging.INFO)
    try:
        fh = logging.FileHandler(data_dir() / "logs" / "diskhunter.log", encoding="utf-8")
        fh.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
        _logger.addHandler(fh)
    except Exception:
        _logger.addHandler(logging.StreamHandler())
    return _logger


# --------------------------------------------------------------------------
# Formatos
# --------------------------------------------------------------------------
def human_size(n: float | int | None) -> str:
    """Convierte bytes a texto legible (1.5 GB)."""
    if n is None:
        return "n/d"
    n = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def fmt_date(ts: float | _dt.datetime | None) -> str:
    if not ts:
        return "—"
    if isinstance(ts, (int, float)):
        try:
            ts = _dt.datetime.fromtimestamp(ts)
        except (OSError, ValueError, OverflowError):
            return "—"
    return ts.strftime("%d/%m/%Y")


def days_since(ts: float | None) -> int | None:
    if not ts:
        return None
    return int((_dt.datetime.now().timestamp() - ts) // 86400)


def filetime_to_ts(ft: int) -> float | None:
    """FILETIME de Windows (100ns desde 1601) a timestamp Unix."""
    if not ft:
        return None
    ts = ft / 10_000_000 - 11644473600
    return ts if ts > 0 else None


def now_str() -> str:
    return _dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


# --------------------------------------------------------------------------
# Privilegios
# --------------------------------------------------------------------------
def is_admin() -> bool:
    if not IS_WINDOWS:
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def relaunch_as_admin() -> bool:
    """Relanza el programa pidiendo elevación (UAC). Devuelve True si se lanzó."""
    if not IS_WINDOWS:
        return False
    if getattr(sys, "frozen", False):
        exe, params = sys.executable, " ".join(f'"{a}"' for a in sys.argv[1:])
    else:
        exe = sys.executable
        params = " ".join(f'"{a}"' for a in [os.path.abspath(sys.argv[0])] + sys.argv[1:])
    rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, None, 1)
    return rc > 32


# --------------------------------------------------------------------------
# Ejecutar comandos / PowerShell sin abrir ventanas
# --------------------------------------------------------------------------
def run_cmd(args, timeout: int = 600, shell: bool = False) -> tuple[int, str, str]:
    """Ejecuta un comando y devuelve (código, stdout, stderr). Nunca lanza."""
    try:
        p = subprocess.run(
            args, capture_output=True, timeout=timeout, shell=shell,
            creationflags=CREATE_NO_WINDOW,
        )
        out = _decode(p.stdout)
        err = _decode(p.stderr)
        return p.returncode, out, err
    except subprocess.TimeoutExpired:
        return -1, "", "Tiempo de espera agotado"
    except Exception as e:  # noqa: BLE001
        return -1, "", str(e)


def _decode(b: bytes) -> str:
    if not b:
        return ""
    for enc in ("utf-8", "cp850", "cp1252"):
        try:
            return b.decode(enc)
        except UnicodeDecodeError:
            continue
    return b.decode("utf-8", errors="replace")


def run_ps(script: str, timeout: int = 600) -> tuple[int, str, str]:
    """Ejecuta un script de PowerShell forzando salida UTF-8."""
    full = "[Console]::OutputEncoding=[Text.Encoding]::UTF8;$ProgressPreference='SilentlyContinue';" + script
    return run_cmd(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
         "-Command", full],
        timeout=timeout,
    )


def run_ps_json(script: str, timeout: int = 600):
    """Ejecuta PowerShell que termina en ConvertTo-Json y devuelve lista de dicts."""
    code, out, err = run_ps(script + " | ConvertTo-Json -Depth 4 -Compress", timeout)
    out = out.strip()
    if not out:
        return []
    try:
        data = json.loads(out)
    except json.JSONDecodeError:
        get_logger().warning("JSON inválido de PowerShell: %s", err or out[:300])
        return []
    if isinstance(data, dict):
        return [data]
    return data or []


def ps_quote(s: str) -> str:
    """Escapa un string para meterlo entre comillas simples en PowerShell."""
    return "'" + str(s).replace("'", "''") + "'"


# --------------------------------------------------------------------------
# Tamaños de carpetas y disco
# --------------------------------------------------------------------------
def is_reparse(entry: os.DirEntry) -> bool:
    try:
        if entry.is_symlink():
            return True
        st = entry.stat(follow_symlinks=False)
        return bool(getattr(st, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT)
    except OSError:
        return True


def folder_size(path, max_files: int | None = None, cancel: threading.Event | None = None,
                older_than_days: int | None = None) -> tuple[int, int]:
    """
    Tamaño total y cantidad de archivos de una carpeta (sin seguir junctions).
    older_than_days: si se indica, sólo cuenta archivos más viejos que N días.
    """
    total = files = 0
    limit_ts = None
    if older_than_days:
        limit_ts = _dt.datetime.now().timestamp() - older_than_days * 86400
    stack = [str(path)]
    while stack:
        if cancel and cancel.is_set():
            break
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for e in it:
                    if is_reparse(e):
                        continue
                    try:
                        if e.is_dir(follow_symlinks=False):
                            stack.append(e.path)
                        else:
                            st = e.stat(follow_symlinks=False)
                            if limit_ts and st.st_mtime > limit_ts:
                                continue
                            total += st.st_size
                            files += 1
                            if max_files and files >= max_files:
                                return total, files
                    except OSError:
                        continue
        except OSError:
            continue
    return total, files


def disk_usage(drive: str = "C:\\") -> tuple[int, int, int]:
    """(total, usado, libre) en bytes."""
    import shutil
    try:
        u = shutil.disk_usage(drive)
        return u.total, u.used, u.free
    except OSError:
        return 0, 0, 0


def list_fixed_drives() -> list[str]:
    if not IS_WINDOWS:
        return ["/"]
    drives = []
    bitmask = ctypes.windll.kernel32.GetLogicalDrives()
    for i in range(26):
        if bitmask & (1 << i):
            d = f"{chr(65 + i)}:\\"
            if ctypes.windll.kernel32.GetDriveTypeW(d) == 3:  # DRIVE_FIXED
                drives.append(d)
    return drives or ["C:\\"]


def env(name: str, default: str = "") -> str:
    return os.environ.get(name, default)


def known_paths() -> dict[str, str]:
    """Rutas de sistema que se usan en todos lados."""
    sysroot = env("SystemRoot", r"C:\Windows")
    drive = env("SystemDrive", "C:") + "\\"
    return {
        "SYSTEMDRIVE": drive,
        "WINDIR": sysroot,
        "PROGRAMFILES": env("ProgramW6432", env("ProgramFiles", r"C:\Program Files")),
        "PROGRAMFILES86": env("ProgramFiles(x86)", r"C:\Program Files (x86)"),
        "PROGRAMDATA": env("ProgramData", r"C:\ProgramData"),
        "LOCALAPPDATA": env("LOCALAPPDATA"),
        "APPDATA": env("APPDATA"),
        "USERPROFILE": env("USERPROFILE"),
        "TEMP": env("TEMP"),
        "PUBLIC": env("PUBLIC", r"C:\Users\Public"),
        "LOCALLOW": str(Path(env("USERPROFILE")) / "AppData" / "LocalLow") if env("USERPROFILE") else "",
        "DOWNLOADS": str(Path(env("USERPROFILE")) / "Downloads") if env("USERPROFILE") else "",
    }


def expand(path: str) -> str:
    """Expande variables tipo %LOCALAPPDATA% y {WINDIR}."""
    p = os.path.expandvars(path)
    for k, v in known_paths().items():
        p = p.replace("{" + k + "}", v)
    return p


def is_protected_path(path: str) -> bool:
    """
    Red de seguridad global: rutas que NUNCA se borran, sin importar qué
    módulo lo pida. Si algo cae acá, se rechaza.
    """
    from config import PROTECTED_PATHS, PROTECTED_EXACT
    p = os.path.normcase(os.path.abspath(path)).rstrip("\\/")
    if len(p) <= 3:          # raíz de una unidad (C:\\)
        return True
    for exact in PROTECTED_EXACT:
        e = os.path.normcase(expand(exact)).rstrip("\\/")
        if len(e) > 3 and "{" not in e and p == e:
            return True
    for prot in PROTECTED_PATHS:
        pp = os.path.normcase(expand(prot)).rstrip("\\/")
        if len(pp) <= 3 or "{" in pp:
            continue
        # p está dentro de algo protegido, o p CONTIENE algo protegido (ej. ProgramData\Microsoft)
        if p == pp or p.startswith(pp + os.sep) or pp.startswith(p + os.sep):
            return True
    return False


# --------------------------------------------------------------------------
# Persistencia JSON (historial, ajustes)
# --------------------------------------------------------------------------
_lock = threading.Lock()


def load_json(path, default):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return default


def save_json(path, data) -> None:
    with _lock:
        tmp = str(path) + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2, default=str)
        os.replace(tmp, path)


def add_history(kind: str, summary: str, freed: int = 0, details: dict | None = None) -> None:
    """Agrega una entrada al historial de limpiezas/optimizaciones."""
    path = data_dir() / "history.json"
    hist = load_json(path, [])
    hist.append({"fecha": now_str(), "tipo": kind, "resumen": summary,
                 "liberado": freed, "detalles": details or {}})
    save_json(path, hist[-500:])


def get_history() -> list[dict]:
    return load_json(data_dir() / "history.json", [])


def get_settings() -> dict:
    from config import DEFAULT_SETTINGS
    s = dict(DEFAULT_SETTINGS)
    s.update(load_json(data_dir() / "settings.json", {}))
    return s


def save_settings(s: dict) -> None:
    save_json(data_dir() / "settings.json", s)


def open_in_explorer(path: str) -> None:
    if IS_WINDOWS and path:
        if os.path.isfile(path):
            subprocess.Popen(["explorer", "/select,", path], creationflags=CREATE_NO_WINDOW)
        elif os.path.isdir(path):
            subprocess.Popen(["explorer", path], creationflags=CREATE_NO_WINDOW)
