# -*- coding: utf-8 -*-
"""
cleaner.py - Análisis y limpieza de categorías, cuarentena (deshacer),
punto de restauración y operaciones especiales (Windows Update, WinSxS,
Windows.old, hibernación, CompactOS, drivers viejos, MSI huérfanos...).

Regla de oro: TODA eliminación pasa por safe_remove_* que consulta
utils.is_protected_path() antes de tocar nada.
"""
from __future__ import annotations

import ctypes
import fnmatch
import glob
import json
import os
import re
import shutil
import stat
import threading
import time
import uuid
from dataclasses import dataclass, field

from config import (CHROMIUM_BROWSERS, CHROMIUM_CACHE_DIRS, CHROMIUM_ROOT_CACHE_DIRS,
                    CLEAN_CATEGORIES, FIREFOX_PROFILES, FIREFOX_ROAMING_PROFILES, LAUNCHER_CACHES)
from utils import (IS_WINDOWS, add_history, data_dir, disk_usage, expand, folder_size, get_logger,
                   get_settings, human_size, is_admin, is_protected_path, is_reparse, known_paths,
                   load_json, now_str, quarantine_dir, run_cmd, run_ps, run_ps_json, save_json)

try:
    import winreg  # type: ignore
except ImportError:  # permite importar el módulo fuera de Windows (tests)
    winreg = None

log = get_logger()


# ==========================================================================
# Estructuras
# ==========================================================================
@dataclass
class CleanItem:
    """Un elemento de la vista previa (carpeta, archivo o acción)."""
    path: str
    size: int = 0
    count: int = 0
    detail: str = ""
    selected: bool = True
    extra: dict = field(default_factory=dict)


@dataclass
class CategoryResult:
    cat: dict
    size: int = 0
    count: int = 0
    items: list = field(default_factory=list)
    note: str = ""
    available: bool = True       # False si no aplica (no existe, no es admin, etc.)
    estimated: bool = False      # tamaño aproximado


def category_by_id(cid: str) -> dict | None:
    return next((c for c in CLEAN_CATEGORIES if c["id"] == cid), None)


# ==========================================================================
# Borrado seguro
# ==========================================================================
def _make_writable(path: str) -> None:
    try:
        os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
    except OSError:
        pass


def safe_remove_file(path: str) -> int:
    """Borra un archivo y devuelve los bytes liberados (0 si no se pudo)."""
    if is_protected_path(path):
        log.warning("Bloqueado por protección: %s", path)
        return 0
    try:
        size = os.path.getsize(path)
    except OSError:
        size = 0
    try:
        os.remove(path)
        return size
    except PermissionError:
        _make_writable(path)
        try:
            os.remove(path)
            return size
        except OSError:
            return 0
    except OSError:
        return 0


def safe_remove_tree(path: str) -> int:
    """Borra una carpeta completa. Devuelve bytes liberados (aprox.)."""
    if is_protected_path(path):
        log.warning("Bloqueado por protección: %s", path)
        return 0
    if not os.path.exists(path):
        return 0
    size, _ = folder_size(path)

    def onerror(func, p, _exc):
        _make_writable(p)
        try:
            func(p)
        except OSError:
            pass

    try:
        # Una junction se borra como enlace, NUNCA se recorre su destino
        if os.path.islink(path) or _is_junction(path):
            os.rmdir(path)
            return 0
        shutil.rmtree(path, onerror=onerror)
    except OSError:
        pass
    remaining, _ = folder_size(path) if os.path.exists(path) else (0, 0)
    return max(0, size - remaining)


def _is_junction(path: str) -> bool:
    try:
        return bool(os.lstat(path).st_file_attributes & 0x400)  # type: ignore[attr-defined]
    except (OSError, AttributeError):
        return False


def clear_folder(base: str, pattern: str = "*", recursive: bool = True,
                 min_age_s: float = 0, cancel: threading.Event | None = None) -> tuple[int, int, int]:
    """
    Borra el CONTENIDO de una carpeta (nunca la carpeta raíz).
    Devuelve (bytes_liberados, archivos_borrados, errores).
    """
    freed = deleted = errors = 0
    if not base or not os.path.isdir(base):
        return 0, 0, 0
    limit = time.time() - min_age_s if min_age_s else None
    dirs_to_check = []
    stack = [base]
    while stack:
        if cancel and cancel.is_set():
            break
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for e in it:
                    if is_reparse(e):
                        # Junction dentro de temp: se elimina el enlace, no el destino
                        if e.is_dir(follow_symlinks=False) and pattern == "*":
                            try:
                                os.rmdir(e.path)
                            except OSError:
                                pass
                        continue
                    if e.is_dir(follow_symlinks=False):
                        if recursive:
                            stack.append(e.path)
                            dirs_to_check.append(e.path)
                        continue
                    if not fnmatch.fnmatch(e.name.lower(), pattern.lower()):
                        continue
                    try:
                        if limit and e.stat().st_mtime > limit:
                            continue
                    except OSError:
                        continue
                    got = safe_remove_file(e.path)
                    if got or not os.path.exists(e.path):
                        freed += got
                        deleted += 1
                    else:
                        errors += 1
        except OSError:
            errors += 1
    # Borra subcarpetas vacías (de la más profunda a la menos)
    for d in sorted(dirs_to_check, key=len, reverse=True):
        try:
            os.rmdir(d)
        except OSError:
            pass
    return freed, deleted, errors


def measure_pattern(base: str, pattern: str, recursive: bool, min_age_s: float = 0) -> tuple[int, int]:
    """Mide lo que borraría clear_folder (sin borrar nada)."""
    if not base or not os.path.isdir(base):
        return 0, 0
    if pattern == "*" and recursive and not min_age_s:
        return folder_size(base)
    total = count = 0
    limit = time.time() - min_age_s if min_age_s else None
    if recursive:
        for root, dirs, files in os.walk(base):
            dirs[:] = [d for d in dirs if not _is_junction(os.path.join(root, d))]
            for f in files:
                if fnmatch.fnmatch(f.lower(), pattern.lower()):
                    p = os.path.join(root, f)
                    try:
                        st = os.stat(p)
                        if limit and st.st_mtime > limit:
                            continue
                        total += st.st_size
                        count += 1
                    except OSError:
                        pass
    else:
        for p in glob.glob(os.path.join(glob.escape(base), pattern)):
            if os.path.isfile(p):
                try:
                    st = os.stat(p)
                    if limit and st.st_mtime > limit:
                        continue
                    total += st.st_size
                    count += 1
                except OSError:
                    pass
    return total, count


# ==========================================================================
# Cuarentena (deshacer)
# ==========================================================================
class Quarantine:
    """
    Mueve archivos/carpetas a <unidad>:\\DiskHunter_Cuarentena\\<lote>.
    Cada lote tiene un manifiesto JSON para restaurar todo a su lugar.
    El espacio se libera de verdad recién al vaciar el lote.
    """

    def __init__(self):
        self.manifest_path = data_dir() / "quarantine.json"

    def _load(self) -> list[dict]:
        return load_json(self.manifest_path, [])

    def _save(self, data: list[dict]) -> None:
        save_json(self.manifest_path, data)

    def new_batch(self, description: str) -> str:
        bid = time.strftime("%Y%m%d_%H%M%S_") + uuid.uuid4().hex[:6]
        data = self._load()
        data.append({"id": bid, "fecha": now_str(), "desc": description, "items": [], "purged": False})
        self._save(data)
        return bid

    def move(self, path: str, batch_id: str, kind: str = "file") -> int:
        """Mueve a cuarentena. Devuelve el tamaño movido (0 si falló)."""
        if is_protected_path(path) or not os.path.exists(path):
            return 0
        drive = os.path.splitdrive(os.path.abspath(path))[0] + "\\"
        qroot = quarantine_dir(drive) / batch_id
        qroot.mkdir(parents=True, exist_ok=True)
        size = folder_size(path)[0] if os.path.isdir(path) else os.path.getsize(path)
        dest = qroot / f"{uuid.uuid4().hex[:10]}_{os.path.basename(path.rstrip(os.sep))}"
        try:
            os.rename(path, dest)  # misma unidad: instantáneo y atómico
        except OSError as e:
            # NUNCA copiar-y-borrar: si una carpeta tiene archivos en uso, el borrado
            # quedaría a medias. Si no se puede mover entera, se deja como está.
            if os.path.isdir(path):
                log.warning("No se movió a cuarentena (en uso o sin permiso): %s: %s", path, e)
                return 0
            try:
                _make_writable(path)
                os.rename(path, dest)
            except OSError as e2:
                log.warning("No se pudo mover a cuarentena %s: %s", path, e2)
                return 0
        data = self._load()
        for b in data:
            if b["id"] == batch_id:
                b["items"].append({"orig": path, "q": str(dest), "size": size, "kind": kind})
                break
        self._save(data)
        return size

    def batches(self) -> list[dict]:
        out = []
        for b in self._load():
            if b.get("purged"):
                continue
            size = sum(i["size"] for i in b["items"] if os.path.exists(i["q"]))
            if b["items"]:
                out.append({**b, "size": size})
        return out

    def total_size(self) -> int:
        return sum(b["size"] for b in self.batches())

    def restore(self, batch_id: str) -> tuple[int, int]:
        """Devuelve (restaurados, fallidos)."""
        data = self._load()
        ok = bad = 0
        for b in data:
            if b["id"] != batch_id:
                continue
            for it in b["items"]:
                if it["kind"] == "regbackup":
                    code, _o, _e = run_cmd(["reg", "import", it["q"]])
                    ok += code == 0
                    bad += code != 0
                    continue
                if not os.path.exists(it["q"]):
                    continue
                try:
                    os.makedirs(os.path.dirname(it["orig"]), exist_ok=True)
                    if os.path.exists(it["orig"]):
                        bad += 1
                        continue
                    os.rename(it["q"], it["orig"])
                    ok += 1
                except OSError:
                    try:
                        shutil.move(it["q"], it["orig"])
                        ok += 1
                    except OSError:
                        bad += 1
            b["purged"] = True
        self._save(data)
        return ok, bad

    def add_registry_backup(self, batch_id: str, reg_file: str, key: str) -> None:
        data = self._load()
        for b in data:
            if b["id"] == batch_id:
                b["items"].append({"orig": key, "q": reg_file, "size": 0, "kind": "regbackup"})
        self._save(data)

    def purge(self, batch_id: str | None = None, older_than_days: int | None = None) -> int:
        """Vacía uno, todos o los lotes viejos. Devuelve bytes liberados."""
        data = self._load()
        freed = 0
        limit = time.time() - older_than_days * 86400 if older_than_days else None
        for b in data:
            if b.get("purged"):
                continue
            if batch_id and b["id"] != batch_id:
                continue
            if limit:
                try:
                    ts = time.mktime(time.strptime(b["fecha"], "%Y-%m-%d %H:%M:%S"))
                except ValueError:
                    ts = 0
                if ts > limit:
                    continue
            for it in b["items"]:
                if it["kind"] == "regbackup":
                    continue
                q = it["q"]
                if os.path.isdir(q):
                    freed += _rmtree_quarantine(q)
                elif os.path.exists(q):
                    try:
                        freed += os.path.getsize(q)
                        _make_writable(q)
                        os.remove(q)
                    except OSError:
                        pass
            for it in b["items"]:  # borra carpeta del lote si quedó vacía
                parent = os.path.dirname(it["q"])
                if it["kind"] != "regbackup":
                    try:
                        os.rmdir(parent)
                    except OSError:
                        pass
            b["purged"] = True
        self._save(data)
        return freed


def _rmtree_quarantine(path: str) -> int:
    size, _ = folder_size(path)

    def onerror(func, p, _exc):
        _make_writable(p)
        try:
            func(p)
        except OSError:
            pass
    shutil.rmtree(path, onerror=onerror)
    return size


# ==========================================================================
# Punto de restauración
# ==========================================================================
def create_restore_point(description: str = "Disk Hunter", force: bool = False) -> tuple[bool, str]:
    """
    Crea un punto de restauración. Windows por defecto permite uno cada
    24 hs, así que se baja temporalmente esa frecuencia a 0.
    """
    if not is_admin():
        return False, "Se necesitan permisos de administrador."
    # Máximo uno cada 24 h: cada punto guarda copias de lo que cambia y puede ocupar varios GB
    state_path = data_dir() / "restore_point.json"
    last = load_json(state_path, {}).get("ts", 0)
    if not force and time.time() - last < 24 * 3600:
        return True, "Ya hay un punto de restauración de las últimas 24 h; no se crea otro."
    key_path = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore"
    prev = None
    try:
        if winreg:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path, 0,
                                winreg.KEY_READ | winreg.KEY_WRITE | winreg.KEY_WOW64_64KEY) as k:
                try:
                    prev = winreg.QueryValueEx(k, "SystemRestorePointCreationFrequency")[0]
                except OSError:
                    prev = None
                winreg.SetValueEx(k, "SystemRestorePointCreationFrequency", 0, winreg.REG_DWORD, 0)
    except OSError:
        pass
    drive = known_paths()["SYSTEMDRIVE"]
    script = (f"Enable-ComputerRestore -Drive '{drive}' -ErrorAction SilentlyContinue;"
              f"Checkpoint-Computer -Description {json.dumps(description)} -RestorePointType MODIFY_SETTINGS -ErrorAction Stop;"
              "'OK'")
    code, out, err = run_ps(script, timeout=600)
    # Deja la frecuencia como estaba
    try:
        if winreg:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path, 0,
                                winreg.KEY_WRITE | winreg.KEY_WOW64_64KEY) as k:
                if prev is None:
                    winreg.DeleteValue(k, "SystemRestorePointCreationFrequency")
                else:
                    winreg.SetValueEx(k, "SystemRestorePointCreationFrequency", 0, winreg.REG_DWORD, prev)
    except OSError:
        pass
    if "OK" in out:
        save_json(state_path, {"ts": time.time(), "desc": description})
        log.info("Punto de restauración creado: %s", description)
        return True, "Punto de restauración creado."
    msg = (err or out).strip().splitlines()[-1:] or ["Error desconocido"]
    return False, "No se pudo crear el punto de restauración: " + msg[0]


# ==========================================================================
# Helpers de rutas especiales
# ==========================================================================
def chromium_cache_paths() -> list[tuple[str, str]]:
    """[(navegador/perfil, ruta de caché)]"""
    out = []
    for name, ud in CHROMIUM_BROWSERS:
        ud = expand(ud)
        if not os.path.isdir(ud):
            continue
        profiles = []
        if name.startswith("Opera"):
            profiles = [ud]  # Opera guarda el perfil en la raíz
            cache_root = ud.replace(expand("{APPDATA}"), expand("{LOCALAPPDATA}"))
            if os.path.isdir(cache_root):
                profiles.append(cache_root)
        else:
            for d in os.listdir(ud):
                if d == "Default" or d.startswith("Profile ") or d in ("Guest Profile", "System Profile"):
                    profiles.append(os.path.join(ud, d))
        for prof in profiles:
            for c in CHROMIUM_CACHE_DIRS:
                p = os.path.join(prof, c)
                if os.path.isdir(p):
                    out.append((f"{name} · {os.path.basename(prof)}", p))
        for c in CHROMIUM_ROOT_CACHE_DIRS:
            p = os.path.join(ud, c)
            if os.path.isdir(p):
                out.append((f"{name} · general", p))
    for base in (expand(FIREFOX_PROFILES), expand(FIREFOX_ROAMING_PROFILES)):
        if os.path.isdir(base):
            for d in os.listdir(base):
                for c in ("cache2", "startupCache", "thumbnails", "jumpListCache"):
                    p = os.path.join(base, d, c)
                    if os.path.isdir(p):
                        out.append((f"Firefox · {d.split('.')[-1]}", p))
    return out


def steam_paths() -> list[str]:
    """Carpeta de Steam y bibliotecas adicionales (libraryfolders.vdf)."""
    roots = set()
    if winreg:
        for hive, key, val in ((winreg.HKEY_CURRENT_USER, r"Software\Valve\Steam", "SteamPath"),
                               (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Valve\Steam", "InstallPath")):
            try:
                with winreg.OpenKey(hive, key) as k:
                    roots.add(os.path.normpath(winreg.QueryValueEx(k, val)[0]))
            except OSError:
                pass
    libs = set()
    for r in list(roots):
        vdf = os.path.join(r, "steamapps", "libraryfolders.vdf")
        try:
            with open(vdf, encoding="utf-8", errors="ignore") as f:
                for m in re.finditer(r'"path"\s+"([^"]+)"', f.read()):
                    libs.add(os.path.normpath(m.group(1).replace("\\\\", "\\")))
        except OSError:
            pass
    return sorted(roots | libs)


def launcher_cache_paths() -> list[str]:
    paths = [expand(p) for p in LAUNCHER_CACHES]
    for root in steam_paths():
        for sub in (r"appcache\httpcache", "htmlcache", "depotcache", "logs", "dumps",
                    r"steamapps\shadercache", r"steamapps\temp"):
            paths.append(os.path.join(root, sub))
    seen, out = set(), []
    for p in paths:
        n = os.path.normcase(p)
        if n not in seen and os.path.isdir(p):
            seen.add(n)
            out.append(p)
    return out


def store_cache_paths() -> list[str]:
    base = os.path.join(expand("{LOCALAPPDATA}"), "Packages")
    out = []
    if os.path.isdir(base):
        for pkg in os.listdir(base):
            for sub in ("LocalCache", "TempState", r"AC\INetCache", r"AC\Temp"):
                p = os.path.join(base, pkg, sub)
                if os.path.isdir(p):
                    out.append(p)
    return out


def recycle_bin_info() -> tuple[int, int]:
    """(bytes, cantidad) en la papelera de todas las unidades."""
    if not IS_WINDOWS:
        return 0, 0

    class SHQUERYRBINFO(ctypes.Structure):
        _fields_ = [("cbSize", ctypes.c_ulong), ("i64Size", ctypes.c_int64), ("i64NumItems", ctypes.c_int64)]
    info = SHQUERYRBINFO()
    info.cbSize = ctypes.sizeof(info)
    if ctypes.windll.shell32.SHQueryRecycleBinW(None, ctypes.byref(info)) == 0:
        return info.i64Size, info.i64NumItems
    return 0, 0


def empty_recycle_bin() -> bool:
    if not IS_WINDOWS:
        return False
    # SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND
    return ctypes.windll.shell32.SHEmptyRecycleBinW(None, None, 0x07) in (0, -2147418113)


def hiberfil_size() -> int:
    p = os.path.join(known_paths()["SYSTEMDRIVE"], "hiberfil.sys")
    try:
        with os.scandir(known_paths()["SYSTEMDRIVE"]) as it:
            for e in it:
                if e.name.lower() == "hiberfil.sys":
                    return e.stat().st_size
    except OSError:
        pass
    try:
        return os.path.getsize(p)
    except OSError:
        return 0


def pagefile_info() -> dict:
    """Info del archivo de paginación (sólo informativo; no se modifica automáticamente)."""
    size = 0
    try:
        with os.scandir(known_paths()["SYSTEMDRIVE"]) as it:
            for e in it:
                if e.name.lower() == "pagefile.sys":
                    size = e.stat().st_size
    except OSError:
        pass
    ram = 0
    try:
        import psutil
        ram = psutil.virtual_memory().total
    except Exception:
        pass
    rows = run_ps_json("Get-CimInstance Win32_ComputerSystem | Select-Object AutomaticManagedPagefile")
    auto = bool(rows and rows[0].get("AutomaticManagedPagefile"))
    tip = ""
    if size and ram and size > ram * 1.0:
        tip = (f"El pagefile ({human_size(size)}) es más grande que tu RAM ({human_size(ram)}). "
               "Podés fijarlo manualmente en 'Configuración avanzada del sistema > Rendimiento > "
               "Memoria virtual' en un tamaño fijo (por ejemplo 4-8 GB) para recuperar espacio. "
               "No se recomienda desactivarlo: algunos programas y juegos fallan sin pagefile.")
    return {"size": size, "ram": ram, "auto": auto, "tip": tip}


def windows_installer_orphans() -> list[tuple[str, int]]:
    """
    .msi/.msp en C:\\Windows\\Installer que ningún producto/parche del registro
    referencia (LocalPackage). Es el mismo criterio que usan PatchCleaner y similares.
    """
    if not winreg:
        return []
    referenced = set()
    base = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData"
    try:
        root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY)
    except OSError:
        return []
    with root:
        for sid in _subkeys(root):
            for sub in ("Products", "Patches"):
                try:
                    k = winreg.OpenKey(root, f"{sid}\\{sub}")
                except OSError:
                    continue
                with k:
                    for code in _subkeys(k):
                        for leaf in (f"{code}\\InstallProperties", code):
                            try:
                                with winreg.OpenKey(k, leaf) as kk:
                                    lp = winreg.QueryValueEx(kk, "LocalPackage")[0]
                                    referenced.add(os.path.normcase(lp))
                                    break
                            except OSError:
                                continue
    if not referenced:  # si el registro no se pudo leer, NO se marca nada como huérfano
        return []
    inst = os.path.join(known_paths()["WINDIR"], "Installer")
    out = []
    try:
        with os.scandir(inst) as it:
            for e in it:
                if e.is_file() and e.name.lower().endswith((".msi", ".msp")):
                    if os.path.normcase(e.path) not in referenced:
                        out.append((e.path, e.stat().st_size))
    except OSError:
        pass
    return out


def _subkeys(k) -> list[str]:
    out, i = [], 0
    while True:
        try:
            out.append(winreg.EnumKey(k, i))
            i += 1
        except OSError:
            return out


def old_driver_packages() -> list[dict]:
    """
    Drivers del Driver Store con versiones más nuevas del mismo paquete.
    Usa Get-WindowsDriver (salida independiente del idioma).
    """
    rows = run_ps_json(
        "Get-WindowsDriver -Online -ErrorAction SilentlyContinue | "
        "Select-Object Driver,OriginalFileName,ProviderName,ClassName,Version,@{n='Date';e={$_.Date.ToString('yyyy-MM-dd')}}",
        timeout=300)
    groups: dict[tuple, list] = {}
    for r in rows:
        ofn = r.get("OriginalFileName") or ""
        key = (os.path.basename(ofn).lower(), (r.get("ProviderName") or "").lower(),
               (r.get("ClassName") or "").lower())
        groups.setdefault(key, []).append(r)
    out = []
    for key, lst in groups.items():
        if len(lst) < 2:
            continue

        def vkey(r):
            try:
                return tuple(int(x) for x in str(r.get("Version", "0")).split("."))
            except ValueError:
                return (0,)
        lst.sort(key=lambda r: (vkey(r), r.get("Date") or ""), reverse=True)
        for old in lst[1:]:
            folder = os.path.dirname(old.get("OriginalFileName") or "")
            size = folder_size(folder)[0] if os.path.isdir(folder) else 0
            out.append({"inf": old.get("Driver"), "name": key[0], "provider": old.get("ProviderName"),
                        "class": old.get("ClassName"), "version": old.get("Version"),
                        "date": old.get("Date"), "newest": lst[0].get("Version"),
                        "folder": folder, "size": size})
    return out


def shadow_copies() -> tuple[list[dict], int]:
    """(lista de instantáneas de la unidad del sistema, espacio usado por todas)."""
    drive = known_paths()["SYSTEMDRIVE"].rstrip("\\")
    rows = run_ps_json(
        "Get-CimInstance Win32_ShadowCopy -ErrorAction SilentlyContinue | Select-Object ID,InstallDate,VolumeName", 120)
    vol = run_ps_json(f"Get-CimInstance Win32_Volume -Filter \"DriveLetter='{drive}'\" | Select-Object DeviceID", 60)
    vid = (vol[0].get("DeviceID") if vol else "") or ""
    copies = [r for r in rows if not vid or (r.get("VolumeName") or "").lower() == vid.lower()]
    used = 0
    st = run_ps_json("Get-CimInstance Win32_ShadowStorage -ErrorAction SilentlyContinue | "
                     "Select-Object UsedSpace,@{n='Vol';e={$_.Volume.DeviceID}}", 60)
    for r in st:
        if not vid or (r.get("Vol") or "").lower() == vid.lower():
            used += int(r.get("UsedSpace") or 0)
    copies.sort(key=lambda r: str(r.get("InstallDate") or ""))
    return copies, used


def _free(drive: str | None = None) -> int:
    return disk_usage(drive or known_paths()["SYSTEMDRIVE"])[2]


def _take_ownership_and_delete(path: str) -> int:
    """Para Windows.old y carpetas del upgrade, que tienen permisos de TrustedInstaller."""
    if not os.path.exists(path) or is_protected_path(path):
        return 0
    before = _free()
    run_cmd(["takeown", "/F", path, "/R", "/A", "/D", "Y"], timeout=3600)
    run_cmd(["icacls", path, "/grant", "*S-1-5-32-544:F", "/T", "/C", "/Q"], timeout=3600)
    run_cmd(["attrib", "-r", "-s", "-h", path + "\\*", "/S", "/D"], timeout=3600)
    run_cmd(f'rd /s /q "{path}"', timeout=3600, shell=True)
    return max(0, _free() - before)


# ==========================================================================
# ANÁLISIS
# ==========================================================================
def analyze_category(cat: dict, settings: dict | None = None,
                     cancel: threading.Event | None = None) -> CategoryResult:
    settings = settings or get_settings()
    res = CategoryResult(cat)
    if cat.get("admin") and not is_admin():
        res.available = False
        res.note = "Requiere administrador"
    min_age_s = _min_age_s(cat, settings)
    cid = cat["id"]
    try:
        if cat["mode"] in ("delete", "quarantine") and not cat.get("itemize"):
            for base, pattern, rec in cat["paths"]:
                b = expand(base)
                size, count = measure_pattern(b, pattern, rec, min_age_s)
                if size or count:
                    res.items.append(CleanItem(b if pattern == "*" else os.path.join(b, pattern), size, count))
                    res.size += size
                    res.count += count
        elif cat.get("itemize"):
            for base, pattern, _rec in cat["paths"]:
                b = expand(base)
                if not os.path.isdir(b):
                    continue
                limit = time.time() - min_age_s
                with os.scandir(b) as it:
                    for e in it:
                        try:
                            st = e.stat(follow_symlinks=False)
                        except OSError:
                            continue
                        if st.st_mtime > limit or e.name.lower() == "desktop.ini":
                            continue
                        size = folder_size(e.path)[0] if e.is_dir(follow_symlinks=False) else st.st_size
                        days = int((time.time() - st.st_mtime) // 86400)
                        res.items.append(CleanItem(e.path, size, 1, f"{days} días sin modificar",
                                                   selected=False))
                        res.size += size
                        res.count += 1
            res.items.sort(key=lambda i: i.size, reverse=True)
        else:
            _analyze_special(cid, res, settings)
    except Exception as e:  # noqa: BLE001
        log.exception("Error analizando %s", cid)
        res.note = f"Error: {e}"
    return res


def _min_age_s(cat: dict, settings: dict) -> float:
    if cat.get("min_age_days_setting"):
        return settings.get(cat["min_age_days_setting"], 7) * 86400
    if cat.get("min_age_hours"):
        return cat["min_age_hours"] * 3600
    return 0


def _analyze_special(cid: str, res: CategoryResult, settings: dict) -> None:
    def add_paths(paths, label=None):
        for p in paths:
            size, count = folder_size(p)
            if size:
                res.items.append(CleanItem(p, size, count, label or ""))
                res.size += size
                res.count += count

    if cid in ("wu_download", "delivery_opt", "windows_old", "upgrade_leftovers"):
        add_paths([expand(b) for b, _p, _r in res.cat["paths"] if os.path.isdir(expand(b))])
        if cid == "windows_old" and res.size:
            res.note = "Al borrarlo ya no podés volver a Windows 10."
    elif cid == "browser_cache":
        for label, p in chromium_cache_paths():
            size, count = folder_size(p)
            if size:
                res.items.append(CleanItem(p, size, count, label))
                res.size += size
                res.count += count
        res.note = "Cerrá los navegadores para limpiar todo."
    elif cid == "launcher_cache":
        add_paths(launcher_cache_paths())
    elif cid == "store_cache":
        add_paths(store_cache_paths())
    elif cid == "recycle_bin":
        size, count = recycle_bin_info()
        res.size, res.count = size, count
        if size:
            res.items.append(CleanItem("Papelera de reciclaje (todas las unidades)", size, count))
    elif cid == "dns_cache":
        res.items.append(CleanItem("ipconfig /flushdns", 0, 0, "No libera disco"))
    elif cid == "shadow_copies":
        copies, used = shadow_copies()
        res.size, res.count = used, max(0, len(copies) - 1)
        res.estimated = True
        if len(copies) > 1:
            res.items.append(CleanItem(f"{len(copies) - 1} puntos de restauración antiguos", used, len(copies) - 1,
                                       "Se conserva el más reciente"))
        res.note = (f"{len(copies)} puntos · ocupan {human_size(used)} en total" if copies
                    else "No hay puntos de restauración")
    elif cid == "hibernation":
        size = hiberfil_size()
        res.size = size
        if size:
            res.items.append(CleanItem(os.path.join(known_paths()["SYSTEMDRIVE"], "hiberfil.sys"), size, 1,
                                       "Desactivar hibernación (powercfg /h off)"))
        else:
            res.note = "La hibernación ya está desactivada."
    elif cid == "installer_orphans":
        for p, s in windows_installer_orphans():
            res.items.append(CleanItem(p, s, 1, "No referenciado por ningún producto instalado", selected=True))
            res.size += s
            res.count += 1
    elif cid == "old_drivers":
        for d in old_driver_packages():
            res.items.append(CleanItem(d["inf"], d["size"], 1,
                                       f"{d['name']} · {d['provider']} · v{d['version']} (hay v{d['newest']})",
                                       extra=d))
            res.size += d["size"]
            res.count += 1
    elif cid in ("component_store", "component_resetbase"):
        res.estimated = True
        res.items.append(CleanItem("DISM /Online /Cleanup-Image /StartComponentCleanup"
                                   + (" /ResetBase" if cid.endswith("resetbase") else ""), 0, 0,
                                   "El espacio real se mide al terminar"))
        res.note = "Tamaño desconocido hasta ejecutar (suele ser 1-6 GB)."
    elif cid == "compact_os":
        code, out, _ = run_cmd(["compact.exe", "/compactos:query"], timeout=120)
        last = out.strip().splitlines()[-1] if out.strip() else ""
        res.estimated = True
        res.items.append(CleanItem("compact.exe /compactos:always", 0, 0, last))
        res.note = "Ahorro típico: 2-4 GB. Tarda 10-20 minutos. Estado actual: " + (last or "desconocido")


# ==========================================================================
# LIMPIEZA
# ==========================================================================
def clean_category(res: CategoryResult, settings: dict | None = None, quarantine: Quarantine | None = None,
                   batch_id: str | None = None, progress_cb=None,
                   cancel: threading.Event | None = None) -> tuple[int, int, list[str]]:
    """
    Limpia los ítems seleccionados de una categoría.
    Devuelve (bytes_liberados, elementos, mensajes).
    """
    settings = settings or get_settings()
    cat = res.cat
    cid = cat["id"]
    freed = count = 0
    msgs: list[str] = []
    min_age_s = _min_age_s(cat, settings)
    selected = [i for i in res.items if i.selected]
    if not selected and cid not in ("recycle_bin", "dns_cache"):
        return 0, 0, msgs
    if cat.get("admin") and not is_admin():
        return 0, 0, [f"{cat['name']}: requiere administrador"]

    def say(t):
        if progress_cb:
            progress_cb(t)

    say(cat["name"])
    if cat["mode"] == "delete" and not cat.get("itemize"):
        for base, pattern, rec in cat["paths"]:
            b = expand(base)
            key = b if pattern == "*" else os.path.join(b, pattern)
            if not any(os.path.normcase(i.path) == os.path.normcase(key) for i in selected):
                continue
            f, n, err = clear_folder(b, pattern, rec, min_age_s, cancel)
            freed += f
            count += n
            if err:
                msgs.append(f"{cat['name']}: {err} archivos en uso no se pudieron borrar")
    elif cat.get("itemize") or cat["mode"] == "quarantine":
        use_q = settings.get("use_quarantine", True) and quarantine and batch_id
        for it in selected:
            if use_q:
                moved = quarantine.move(it.path, batch_id, "dir" if os.path.isdir(it.path) else "file")
                freed += moved
                count += 1 if moved else 0
            else:
                freed += safe_remove_tree(it.path) if os.path.isdir(it.path) else safe_remove_file(it.path)
                count += 1
    else:
        f, n, m = _clean_special(cid, selected, settings, quarantine, batch_id, say, cancel)
        freed += f
        count += n
        msgs.extend(m)
    log.info("Limpieza %s: %s (%d elementos)", cid, human_size(freed), count)
    return freed, count, msgs


def _clean_special(cid, selected, settings, quarantine, batch_id, say, cancel):
    freed = count = 0
    msgs = []
    if cid == "wu_download":
        say("Deteniendo Windows Update...")
        for svc in ("wuauserv", "bits", "dosvc", "UsoSvc"):
            run_cmd(["net", "stop", svc, "/y"], timeout=120)
        for it in selected:
            f, n, _e = clear_folder(it.path, "*", True, 0, cancel)
            freed += f
            count += n
        for svc in ("bits", "wuauserv", "dosvc", "UsoSvc"):
            run_cmd(["net", "start", svc], timeout=120)
    elif cid == "delivery_opt":
        before = _free()
        run_ps("Delete-DeliveryOptimizationCache -Force -ErrorAction SilentlyContinue", timeout=300)
        run_cmd(["net", "stop", "dosvc", "/y"], timeout=120)
        for it in selected:
            clear_folder(it.path, "*", True, 0, cancel)
        run_cmd(["net", "start", "dosvc"], timeout=120)
        freed = max(0, _free() - before)
        count = len(selected)
    elif cid in ("browser_cache", "launcher_cache", "store_cache"):
        for it in selected:
            say(f"Limpiando {it.detail or it.path}")
            f, n, err = clear_folder(it.path, "*", True, 0, cancel)
            freed += f
            count += n
            if err and cid == "browser_cache":
                msgs.append(f"{it.detail}: {err} archivos en uso (¿navegador abierto?)")
    elif cid == "recycle_bin":
        size, n = recycle_bin_info()
        if empty_recycle_bin():
            freed, count = size, n
    elif cid == "shadow_copies":
        before = _free()
        copies, _used = shadow_copies()
        for c in copies[:-1]:  # todas menos la más reciente
            sid = c.get("ID") or ""
            if re.fullmatch(r"\{[0-9A-Fa-f-]{36}\}", sid):
                code, _o, _e = run_cmd(["vssadmin", "delete", "shadows", f"/shadow={sid}", "/quiet"], timeout=600)
                count += code == 0
        freed = max(0, _free() - before)
        msgs.append(f"Puntos de restauración borrados: {count}. Se conservó el más reciente.")
    elif cid == "dns_cache":
        run_cmd(["ipconfig", "/flushdns"])
        msgs.append("Caché DNS vaciada.")
    elif cid in ("windows_old", "upgrade_leftovers"):
        for it in selected:
            say(f"Tomando posesión y borrando {it.path} (puede tardar)...")
            freed += _take_ownership_and_delete(it.path)
            count += 1
    elif cid == "installer_orphans":
        for it in selected:
            if quarantine and batch_id:
                moved = quarantine.move(it.path, batch_id)
                freed += moved
                count += 1 if moved else 0
    elif cid == "old_drivers":
        for it in selected:
            inf = it.extra.get("inf") or it.path
            say(f"Quitando driver viejo {inf}...")
            code, out, err = run_cmd(["pnputil", "/delete-driver", inf], timeout=300)
            if code == 0:
                freed += it.size
                count += 1
            else:
                msgs.append(f"{inf}: Windows no permitió borrarlo (probablemente en uso).")
    elif cid in ("component_store", "component_resetbase"):
        say("Ejecutando DISM (puede tardar 5-20 minutos)...")
        before = _free()
        args = ["dism.exe", "/Online", "/Cleanup-Image", "/StartComponentCleanup"]
        if cid == "component_resetbase":
            args.append("/ResetBase")
        code, out, err = run_cmd(args, timeout=7200)
        freed = max(0, _free() - before)
        count = 1
        if code != 0:
            msgs.append(f"DISM terminó con código {code}.")
    elif cid == "hibernation":
        mode = settings.get("hiber_mode", "off")
        before = _free()
        if mode == "reduced":
            run_cmd(["powercfg", "/h", "/type", "reduced"])
        else:
            run_cmd(["powercfg", "/h", "off"])
        time.sleep(1)
        freed = max(0, _free() - before)
        count = 1
        msgs.append("Hibernación " + ("reducida." if mode == "reduced" else
                                      "desactivada. Para volver: powercfg /h on"))
    elif cid == "compact_os":
        say("Comprimiendo Windows (CompactOS)... puede tardar 20 minutos")
        before = _free()
        code, out, err = run_cmd(["compact.exe", "/compactos:always"], timeout=7200)
        freed = max(0, _free() - before)
        count = 1
        msgs.append("CompactOS aplicado. Para revertir: compact /compactos:never")
    return freed, count, msgs


def run_cleanup(results: list[CategoryResult], settings: dict | None = None, progress_cb=None,
                cancel: threading.Event | None = None, label: str = "Limpieza") -> dict:
    """Ejecuta varias categorías, registra historial y devuelve un resumen."""
    settings = settings or get_settings()
    q = Quarantine()
    batch = q.new_batch(label)
    total = 0
    summary = []
    msgs = []
    before_free = _free()
    for i, r in enumerate(results):
        if cancel and cancel.is_set():
            break
        if progress_cb:
            progress_cb(f"[{i + 1}/{len(results)}] {r.cat['name']}", i / max(1, len(results)))
        freed, n, m = clean_category(r, settings, q, batch,
                                     (lambda t: progress_cb(t, i / max(1, len(results)))) if progress_cb else None,
                                     cancel)
        total += freed
        summary.append({"categoria": r.cat["name"], "liberado": freed, "elementos": n})
        msgs.extend(m)
    after_free = _free()
    real = max(0, after_free - before_free)
    q_size = sum(b["size"] for b in q.batches() if b["id"] == batch)
    add_history(label, f"{len(summary)} categorías", real,
                {"categorias": summary, "en_cuarentena": q_size, "lote": batch})
    return {"freed_calc": total, "freed_real": real, "quarantined": q_size, "summary": summary,
            "messages": msgs, "batch": batch}
