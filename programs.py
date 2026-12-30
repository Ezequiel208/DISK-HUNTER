# -*- coding: utf-8 -*-
"""
programs.py - Programas instalados, uso real, desinstalación estilo Revo
(desinstalador nativo + escaneo de residuos) y detección de carpetas
huérfanas de programas que ya no existen.

Fuentes del "último uso" (se toma la más reciente):
  1. UserAssist (registro, HKCU): ejecuciones desde el Explorador/Inicio,
     con contador y fecha. Los nombres vienen en ROT13.
  2. Prefetch (C:\\Windows\\Prefetch\\*.pf): fecha de la última ejecución
     de cada .exe, sin importar cómo se lanzó (requiere admin).
  3. Fecha de último acceso de los .exe de la carpeta del programa.
"""
from __future__ import annotations

import codecs
import csv
import os
import re
import struct
import subprocess
import threading
import time
from dataclasses import dataclass, field

from config import ORPHAN_IGNORE, ORPHAN_IGNORE_PREFIX, PUP_NAMES, PUP_PUBLISHERS, ROOT_IGNORE
from utils import (data_dir, expand, filetime_to_ts, folder_size,
                   get_logger, is_protected_path, known_paths, run_cmd, run_ps_json)

try:
    import winreg  # type: ignore
except ImportError:
    winreg = None

log = get_logger()

UNINSTALL_KEYS = [
    ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", 64),
    ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", 32),
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Uninstall", 64),
]

# GUIDs de KNOWNFOLDERID que aparecen en las rutas de UserAssist
KNOWN_FOLDER_GUIDS = {
    "{6D809377-6AF0-444B-8957-A3773F02200E}": "{PROGRAMFILES}",
    "{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}": "{PROGRAMFILES86}",
    "{F38BF404-1D43-42F2-9305-67DE0B28FC23}": "{WINDIR}",
    "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}": r"{WINDIR}\System32",
    "{D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27}": r"{WINDIR}\SysWOW64",
    "{0139D44E-6AFE-49F2-8690-3DAFCAE6FFB8}": r"{PROGRAMDATA}\Microsoft\Windows\Start Menu\Programs",
    "{A77F5D77-2E2B-44C3-A6A2-ABA601054A51}": r"{APPDATA}\Microsoft\Windows\Start Menu\Programs",
    "{F1B32785-6FBA-4FCF-9D55-7B8E7F157091}": "{LOCALAPPDATA}",
    "{3EB685DB-65F9-4CF6-A03A-E3EF65729F3D}": "{APPDATA}",
    "{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}": r"{USERPROFILE}\Desktop",
    "{374DE290-123F-4565-9164-39C4925E467B}": "{DOWNLOADS}",
    "{5E6C858F-0E22-4760-9AFE-EA3317B67173}": "{USERPROFILE}",
}

HIVES = {"HKLM": "HKEY_LOCAL_MACHINE", "HKCU": "HKEY_CURRENT_USER"}


def _hive(h):
    return winreg.HKEY_LOCAL_MACHINE if h == "HKLM" else winreg.HKEY_CURRENT_USER


def _view(bits):
    return winreg.KEY_WOW64_64KEY if bits == 64 else winreg.KEY_WOW64_32KEY


def norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (s or "").lower())


def clean_name(name: str) -> str:
    """'Audacity 3.4.2 (64-bit)' -> 'audacity'"""
    n = (name or "").lower()
    n = re.sub(r"\(.*?\)|\[.*?\]", " ", n)
    n = re.sub(r"\b(v(ersion)?\s*)?\d+([._]\d+)+\b|\bv\d+\b", " ", n)   # versiones (3.4.2, v2), no '7-Zip'
    n = re.sub(r"\b(x64|x86|64-bit|32-bit|64 bit|32 bit|amd64|win64|win32|setup|installer|update|edition)\b", " ", n)
    return norm(n)


# ==========================================================================
# Modelo
# ==========================================================================
@dataclass
class Program:
    name: str
    version: str = ""
    publisher: str = ""
    install_date: float | None = None
    size: int = 0
    size_from_registry: bool = False
    location: str = ""
    uninstall: str = ""
    quiet_uninstall: str = ""
    icon: str = ""
    reg_hive: str = ""
    reg_path: str = ""
    reg_bits: int = 64
    is_msi: bool = False
    product_code: str = ""
    last_used: float | None = None
    last_used_source: str = ""
    run_count: int = 0
    pup: str = ""                 # motivo si es PUP
    exes: list = field(default_factory=list)

    @property
    def key(self):
        return f"{self.reg_hive}\\{self.reg_path}|{self.reg_bits}"

    @property
    def base_dir(self) -> str:
        """Carpeta del programa (InstallLocation, o deducida del ícono/desinstalador)."""
        for cand in (self.location, _path_from_cmd(self.icon), _path_from_cmd(self.uninstall)):
            if not cand:
                continue
            d = cand if os.path.isdir(cand) else os.path.dirname(cand)
            if d and os.path.isdir(d) and not _is_generic_dir(d):
                return d
        return ""


def _is_generic_dir(d: str) -> bool:
    kp = known_paths()
    generic = {os.path.normcase(x.rstrip("\\")) for x in
               (kp["PROGRAMFILES"], kp["PROGRAMFILES86"], kp["WINDIR"], kp["PROGRAMDATA"],
                os.path.join(kp["WINDIR"], "System32"), os.path.join(kp["WINDIR"], "SysWOW64"),
                os.path.join(kp["WINDIR"], "Installer"), kp["LOCALAPPDATA"], kp["APPDATA"],
                os.path.join(kp["PROGRAMDATA"], "Package Cache"), kp["SYSTEMDRIVE"].rstrip("\\"))}
    nd = os.path.normcase(d.rstrip("\\"))
    return nd in generic or "package cache" in nd or nd.startswith(os.path.normcase(os.path.join(kp["WINDIR"], "Installer")))


def _path_from_cmd(cmd: str) -> str:
    """Extrae la ruta del ejecutable de un string tipo '"C:\\x\\a.exe",0' o 'C:\\x y\\a.exe /S'."""
    if not cmd:
        return ""
    c = cmd.strip()
    if c.startswith('"'):
        p = c[1:].split('"', 1)[0]
    else:
        m = re.match(r"(.+?\.(exe|ico|dll))", c, re.I)
        p = m.group(1) if m else c.split(",")[0]
    p = os.path.expandvars(p.split(",")[0].strip())
    return p if os.path.exists(p) else ""


# ==========================================================================
# Lectura del registro
# ==========================================================================
def _qv(k, name, default=None):
    try:
        return winreg.QueryValueEx(k, name)[0]
    except OSError:
        return default


def get_installed_programs() -> list[Program]:
    if not winreg:
        return []
    progs: dict[str, Program] = {}
    for hive, path, bits in UNINSTALL_KEYS:
        try:
            root = winreg.OpenKey(_hive(hive), path, 0, winreg.KEY_READ | _view(bits))
        except OSError:
            continue
        with root:
            i = 0
            while True:
                try:
                    sub = winreg.EnumKey(root, i)
                except OSError:
                    break
                i += 1
                try:
                    with winreg.OpenKey(root, sub) as k:
                        name = _qv(k, "DisplayName")
                        if not name or _qv(k, "SystemComponent") == 1:
                            continue
                        if _qv(k, "ParentKeyName") or _qv(k, "ReleaseType") in ("Update", "Hotfix", "Security Update"):
                            continue
                        uninstall = _qv(k, "UninstallString", "") or ""
                        if not uninstall and not _qv(k, "QuietUninstallString"):
                            continue
                        p = Program(name=str(name).strip(), version=str(_qv(k, "DisplayVersion", "") or ""),
                                    publisher=str(_qv(k, "Publisher", "") or "").strip(),
                                    location=str(_qv(k, "InstallLocation", "") or "").strip().strip('"'),
                                    uninstall=str(uninstall), quiet_uninstall=str(_qv(k, "QuietUninstallString", "") or ""),
                                    icon=str(_qv(k, "DisplayIcon", "") or ""), reg_hive=hive,
                                    reg_path=f"{path}\\{sub}", reg_bits=bits,
                                    is_msi=_qv(k, "WindowsInstaller") == 1 or sub.startswith("{") and "msiexec" in uninstall.lower(),
                                    product_code=sub if sub.startswith("{") else "")
                        est = _qv(k, "EstimatedSize")
                        if isinstance(est, int) and est > 0:
                            p.size = est * 1024
                            p.size_from_registry = True
                        d = _qv(k, "InstallDate")
                        if d and re.fullmatch(r"\d{8}", str(d)):
                            try:
                                p.install_date = time.mktime(time.strptime(str(d), "%Y%m%d"))
                            except (ValueError, OverflowError):
                                pass
                        if p.install_date is None:
                            try:
                                info = winreg.QueryInfoKey(k)
                                p.install_date = filetime_to_ts(info[2])
                            except OSError:
                                pass
                        dedup = norm(p.name) + norm(p.version)
                        if dedup not in progs:
                            progs[dedup] = p
                except OSError:
                    continue
    for p in progs.values():
        p.pup = detect_pup(p)
    return sorted(progs.values(), key=lambda x: x.name.lower())


def detect_pup(p: Program) -> str:
    n, pub = p.name.lower(), p.publisher.lower()
    for k in PUP_NAMES:
        if k in n:
            return f"Nombre conocido de PUP ({k})"
    for k in PUP_PUBLISHERS:
        if k in pub:
            return f"Editor asociado a PUPs ({p.publisher})"
    loc = (p.base_dir or "").lower()
    if loc and ("\\temp\\" in loc or loc.endswith("\\temp")):
        return "Instalado en carpeta temporal"
    if loc and "\\appdata\\roaming\\" in loc and not p.publisher:
        return "En AppData\\Roaming y sin editor"
    if not p.publisher and not p.version and p.base_dir.lower().startswith(expand("{LOCALAPPDATA}").lower()):
        return "Sin editor ni versión, en AppData"
    return ""


# ==========================================================================
# Uso real (UserAssist + Prefetch + atime)
# ==========================================================================
def read_userassist() -> dict[str, tuple[int, float | None]]:
    """{ruta_exe_normalizada: (veces_ejecutado, último_uso_ts)}"""
    out: dict[str, tuple[int, float | None]] = {}
    if not winreg:
        return out
    base = r"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist"
    try:
        root = winreg.OpenKey(winreg.HKEY_CURRENT_USER, base)
    except OSError:
        return out
    with root:
        i = 0
        while True:
            try:
                guid = winreg.EnumKey(root, i)
            except OSError:
                break
            i += 1
            try:
                k = winreg.OpenKey(root, guid + r"\Count")
            except OSError:
                continue
            with k:
                j = 0
                while True:
                    try:
                        name, data, _t = winreg.EnumValue(k, j)
                    except OSError:
                        break
                    j += 1
                    if not isinstance(data, bytes) or len(data) < 68:
                        continue
                    path = codecs.decode(name, "rot_13")
                    for g, repl in KNOWN_FOLDER_GUIDS.items():
                        if path.upper().startswith(g):
                            path = expand(repl) + path[len(g):]
                            break
                    count = struct.unpack_from("<I", data, 4)[0]
                    ft = struct.unpack_from("<Q", data, 60)[0]
                    ts = filetime_to_ts(ft)
                    key = os.path.normcase(path)
                    prev = out.get(key)
                    if prev:
                        count += prev[0]
                        ts = max(filter(None, [ts, prev[1]]), default=None)
                    out[key] = (count, ts)
    return out


def read_prefetch() -> dict[str, float]:
    """{NOMBRE.EXE: última ejecución}"""
    out: dict[str, float] = {}
    pf = os.path.join(known_paths()["WINDIR"], "Prefetch")
    try:
        with os.scandir(pf) as it:
            for e in it:
                if e.name.lower().endswith(".pf") and "-" in e.name:
                    exe = e.name.rsplit("-", 1)[0].upper()
                    m = e.stat().st_mtime
                    if m > out.get(exe, 0):
                        out[exe] = m
    except OSError:
        pass
    return out


def _find_exes(folder: str, limit: int = 60) -> list[str]:
    exes = []
    if not folder or not os.path.isdir(folder):
        return exes
    base_depth = folder.rstrip("\\").count("\\")
    for root, dirs, files in os.walk(folder):
        if root.count("\\") - base_depth >= 3:
            dirs[:] = []
        dirs[:] = [d for d in dirs if d.lower() not in ("uninstall", "redist", "_commonredist", "installer")]
        for f in files:
            fl = f.lower()
            if fl.endswith(".exe") and not any(x in fl for x in ("unins", "uninst", "setup", "update", "crash", "helper", "redist")):
                exes.append(os.path.join(root, f))
                if len(exes) >= limit:
                    return exes
    return exes


def enrich_usage(progs: list[Program], compute_missing_sizes: bool = True, progress_cb=None,
                 cancel: threading.Event | None = None) -> None:
    ua = read_userassist()
    pf = read_prefetch()
    for i, p in enumerate(progs):
        if cancel and cancel.is_set():
            return
        if progress_cb and i % 5 == 0:
            progress_cb(f"Analizando uso: {p.name}", i / max(1, len(progs)))
        folder = p.base_dir
        if compute_missing_sizes and not p.size_from_registry and folder:
            p.size = folder_size(folder)[0]
        p.exes = _find_exes(folder)
        best, src, runs = None, "", 0
        for exe in p.exes:
            u = ua.get(os.path.normcase(exe))
            if u:
                runs += u[0]
                if u[1] and (best is None or u[1] > best):
                    best, src = u[1], "UserAssist"
            t = pf.get(os.path.basename(exe).upper())
            if t and (best is None or t > best):
                best, src = t, "Prefetch"
        if best is None:
            # Fallback: último acceso del .exe principal (puede estar desactualizado en NTFS)
            for exe in p.exes[:10]:
                try:
                    a = os.stat(exe).st_atime
                    if p.install_date and a < p.install_date:
                        continue
                    if best is None or a > best:
                        best, src = a, "Acceso a archivo"
                except OSError:
                    pass
        p.last_used, p.last_used_source, p.run_count = best, src, runs


def export_programs(progs: list[Program], path: str) -> None:
    from utils import fmt_date, human_size
    if path.lower().endswith(".csv"):
        with open(path, "w", newline="", encoding="utf-8-sig") as f:
            w = csv.writer(f, delimiter=";")
            w.writerow(["Nombre", "Versión", "Editor", "Instalado", "Tamaño (MB)", "Último uso",
                        "Fuente uso", "Ejecuciones", "Ubicación", "PUP"])
            for p in progs:
                w.writerow([p.name, p.version, p.publisher, fmt_date(p.install_date),
                            round(p.size / 1048576, 1), fmt_date(p.last_used), p.last_used_source,
                            p.run_count, p.base_dir, p.pup])
    else:
        with open(path, "w", encoding="utf-8") as f:
            for p in progs:
                f.write(f"{p.name} {p.version} | {p.publisher} | {human_size(p.size)} | "
                        f"instalado {fmt_date(p.install_date)} | último uso {fmt_date(p.last_used)}\n")


# ==========================================================================
# Desinstalación nativa
# ==========================================================================
def build_uninstall_command(p: Program, quiet: bool = False) -> str:
    cmd = (p.quiet_uninstall if quiet and p.quiet_uninstall else p.uninstall).strip()
    if re.search(r"msiexec", cmd, re.I):
        code = re.search(r"\{[0-9A-F-]{36}\}", cmd, re.I)
        code = code.group(0) if code else p.product_code
        return f'msiexec.exe /x {code}' + (" /qb" if quiet else "")
    if not cmd.startswith('"'):
        m = re.match(r"(.+?\.exe)(.*)$", cmd, re.I)
        if m and " " in m.group(1):
            cmd = f'"{m.group(1)}"{m.group(2)}'
    return cmd


UNINSTALLER_HINTS = ("unins", "uninst", "_iu", "au_.exe", "un_a", "un.exe", "msiexec", "setup", ".tmp",
                     "install", "remove", "nsu", "_un")


def run_native_uninstaller(p: Program, quiet: bool = False, status_cb=None,
                           stop_waiting: threading.Event | None = None, timeout: int = 3600) -> int:
    """
    Ejecuta el desinstalador del programa y espera a que termine. Muchos
    desinstaladores (Inno Setup, NSIS) se copian a %TEMP% y el proceso
    original termina enseguida: por eso también se esperan los procesos
    hijos/nuevos con nombre de desinstalador.
    """
    import psutil
    cmd = build_uninstall_command(p, quiet)
    log.info("Desinstalando %s: %s", p.name, cmd)
    t0 = time.time()
    try:
        proc = subprocess.Popen(cmd, shell=True)
    except OSError as e:
        log.error("No se pudo lanzar el desinstalador: %s", e)
        return -1
    while proc.poll() is None:
        if stop_waiting and stop_waiting.is_set():
            return 0
        if time.time() - t0 > timeout:
            return -1
        time.sleep(0.5)
    # Espera a desinstaladores "rebotados"
    while time.time() - t0 < timeout:
        if stop_waiting and stop_waiting.is_set():
            break
        alive = []
        for pr in psutil.process_iter(["name", "create_time", "exe"]):
            try:
                if pr.info["create_time"] and pr.info["create_time"] >= t0 - 1:
                    nm = (pr.info["name"] or "").lower()
                    exe = (pr.info["exe"] or "").lower()
                    if any(h in nm for h in UNINSTALLER_HINTS) or "\\temp\\" in exe:
                        alive.append(nm)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        if not alive:
            break
        if status_cb:
            status_cb("Esperando al desinstalador: " + ", ".join(sorted(set(alive))[:3]))
        time.sleep(1)
    return proc.returncode or 0


def program_still_installed(p: Program) -> bool:
    if not winreg:
        return False
    try:
        with winreg.OpenKey(_hive(p.reg_hive), p.reg_path, 0, winreg.KEY_READ | _view(p.reg_bits)):
            return True
    except OSError:
        return False


# ==========================================================================
# Residuos (estilo Revo)
# ==========================================================================
@dataclass
class Residual:
    kind: str           # carpeta | registro | acceso_directo | tarea | servicio | archivo
    path: str
    size: int = 0
    detail: str = ""
    confidence: str = "alta"   # alta | media
    selected: bool = True
    extra: dict = field(default_factory=dict)


def _program_tokens(p: Program) -> tuple[set[str], str]:
    cn = clean_name(p.name)
    toks = {cn} if len(cn) >= 3 else set()
    first = norm(re.split(r"[\s\-_.]+", p.name.strip())[0]) if p.name.strip() else ""
    if len(first) >= 4 and not first.isdigit():   # primera palabra del nombre (p. ej. 'Audacity')
        toks.add("~" + first)                       # token débil: como mucho confianza media
    bd = p.base_dir
    if bd:
        toks.add(norm(os.path.basename(bd)))
    ign = {norm(x) for x in ORPHAN_IGNORE}
    toks = {t for t in toks if t and t.lstrip("~") not in ign and len(t.lstrip("~")) >= 3}
    return toks, norm(p.publisher)


_GENERIC = {norm(x) for x in ORPHAN_IGNORE} | {"microsoft", "windows", "google", "apple", "adobe", "intel",
                                                "nvidia", "amd", "programs", "common", "shared", "data", "cache"}


def _matches(folder_name: str, toks: set[str]) -> str:
    """'alta' si coincide exacto/prefijo largo, 'media' si es parecido, '' si no."""
    f = norm(folder_name)
    if not f or len(f) < 3 or f in _GENERIC:
        return ""
    best = ""
    for raw in toks:
        weak = raw.startswith("~")
        t = raw.lstrip("~")
        # El nombre de la carpeta tiene que contener el token, o ser casi igual de largo:
        # 'Microsoft' NO es residuo de 'Microsoft Update Health Tools'.
        if f == t or (len(t) >= 5 and (f.startswith(t) or (t.startswith(f) and len(f) >= 0.8 * len(t)))):
            if not weak:
                return "alta"
            best = "media"
        elif len(t) >= 5 and (t in f or (f in t and len(f) >= 0.6 * len(t))) and min(len(f), len(t)) >= 4:
            best = "media"
    return best


def _residual_roots() -> list[str]:
    kp = known_paths()
    roots = [kp["PROGRAMFILES"], kp["PROGRAMFILES86"], kp["PROGRAMDATA"], kp["LOCALAPPDATA"],
             kp["APPDATA"], kp["LOCALLOW"], os.path.join(kp["USERPROFILE"], "Documents"),
             os.path.join(kp["APPDATA"], r"Microsoft\Windows\Start Menu\Programs"),
             os.path.join(kp["PROGRAMDATA"], r"Microsoft\Windows\Start Menu\Programs"),
             os.path.join(kp["LOCALAPPDATA"], "Programs")]
    return [r for r in roots if r and os.path.isdir(r)]


def _used_by_others(path: str, others: list[Program], this: Program) -> bool:
    npath = os.path.normcase(path.rstrip("\\"))
    for o in others:
        if o is this:
            continue
        od = o.base_dir
        if od:
            nod = os.path.normcase(od.rstrip("\\"))
            if nod == npath or nod.startswith(npath + "\\") or npath.startswith(nod + "\\"):
                return True
        if clean_name(o.name) and clean_name(o.name) == norm(os.path.basename(path)):
            return True
    return False


def find_residuals(p: Program, others: list[Program], deep: bool = True, progress_cb=None) -> list[Residual]:
    """Busca todo lo que dejó un programa después de desinstalarse."""
    out: list[Residual] = []
    toks, pub = _program_tokens(p)
    if not toks:
        return out
    seen = set()

    def add(r: Residual):
        k = (r.kind, os.path.normcase(r.path))
        if k in seen:
            return
        if r.kind in ("carpeta", "archivo", "acceso_directo") and is_protected_path(r.path):
            return
        seen.add(k)
        out.append(r)

    # 1) Carpeta de instalación que quedó
    bd = p.location or ""
    if bd and os.path.isdir(bd) and not _is_generic_dir(bd) and not _used_by_others(bd, others, p):
        add(Residual("carpeta", bd, folder_size(bd)[0], "Carpeta de instalación"))

    # 2) Carpetas en Program Files, ProgramData, AppData, Documentos, Menú Inicio
    if progress_cb:
        progress_cb("Buscando carpetas residuales...")
    for root in _residual_roots():
        try:
            entries = list(os.scandir(root))
        except OSError:
            continue
        for e in entries:
            if not e.is_dir(follow_symlinks=False):
                continue
            conf = _matches(e.name, toks)
            if conf and not _used_by_others(e.path, others, p):
                add(Residual("carpeta", e.path, folder_size(e.path)[0], f"En {os.path.basename(root)}", conf, conf == "alta"))
            # Editor\Programa (p. ej. AppData\Roaming\Ubisoft\Juego)
            elif pub and len(pub) >= 4 and norm(e.name) in (pub, pub[:len(norm(e.name))]) and len(norm(e.name)) >= 4:
                try:
                    for sub in os.scandir(e.path):
                        if sub.is_dir(follow_symlinks=False):
                            c2 = _matches(sub.name, toks)
                            if c2 and not _used_by_others(sub.path, others, p):
                                add(Residual("carpeta", sub.path, folder_size(sub.path)[0],
                                             f"En {e.name}", c2, c2 == "alta"))
                except OSError:
                    pass

    # 3) Registro
    if progress_cb:
        progress_cb("Buscando claves de registro...")
    out.extend(_registry_residuals(p, toks, pub, others))

    if deep:
        # 4) Accesos directos rotos o que apuntan al programa
        if progress_cb:
            progress_cb("Buscando accesos directos...")
        for sc in list_shortcuts():
            tgt = sc.get("Target") or ""
            name = os.path.splitext(os.path.basename(sc["Path"]))[0]
            broken = sc.get("broken")
            points_here = bd and tgt.lower().startswith(bd.lower())
            if points_here or (broken and _matches(name, toks)):
                add(Residual("acceso_directo", sc["Path"], 0, f"→ {tgt or '(vacío)'}"))
        # 5) Tareas programadas
        if progress_cb:
            progress_cb("Buscando tareas programadas...")
        for t in list_scheduled_tasks():
            ex = (t.get("Exec") or "").lower()
            nm = t.get("Name") or ""
            if (bd and bd.lower() in ex) or _matches(nm, toks) or any(tk in norm(ex) for tk in toks if not tk.startswith("~") and len(tk) >= 5):
                add(Residual("tarea", (t.get("Path") or "\\") + nm, 0, ex or "", "alta" if bd and bd.lower() in ex else "media"))
        # 6) Servicios
        try:
            import psutil
            for s in psutil.win_service_iter():
                try:
                    info = s.as_dict()
                except Exception:
                    continue
                binp = (info.get("binpath") or "").lower()
                if (bd and bd.lower() in binp) or _matches(info.get("name", ""), toks) or _matches(info.get("display_name", ""), toks):
                    exe = _path_from_cmd(info.get("binpath") or "")
                    add(Residual("servicio", info["name"], 0, f"{info.get('display_name')} · {info.get('binpath')}",
                                 "alta" if not exe else "media", not exe))
        except Exception:
            pass
    return out


def _registry_residuals(p: Program, toks: set[str], pub: str, others: list[Program]) -> list[Residual]:
    out = []
    if not winreg:
        return out
    skip = {"microsoft", "classes", "policies", "wow6432node", "clients", "registeredapplications",
            "intel", "nvidia corporation", "amd", "realtek", "google", "mozilla", "oem", "odbc", "partner"}
    other_names = {clean_name(o.name) for o in others if o is not p}
    bases = [("HKCU", r"Software", 64), ("HKLM", r"SOFTWARE", 64), ("HKLM", r"SOFTWARE", 32)]
    for hive, base, bits in bases:
        try:
            root = winreg.OpenKey(_hive(hive), base, 0, winreg.KEY_READ | _view(bits))
        except OSError:
            continue
        with root:
            for sub in _enum_keys(root):
                if sub.lower() in skip:
                    continue
                conf = _matches(sub, toks)
                path = f"{hive}\\{base}\\{sub}" + ("" if bits == 64 or hive == "HKCU" else " (32 bits)")
                if conf and norm(sub) not in other_names:
                    out.append(Residual("registro", path, 0, "Clave del programa", conf, conf == "alta",
                                        {"hive": hive, "key": f"{base}\\{sub}", "bits": bits}))
                elif pub and len(norm(sub)) >= 4 and norm(sub) == pub:
                    try:
                        with winreg.OpenKey(root, sub) as pk:
                            children = _enum_keys(pk)
                    except OSError:
                        children = []
                    for ch in children:
                        c2 = _matches(ch, toks)
                        if c2:
                            out.append(Residual("registro", f"{path}\\{ch}", 0, f"Bajo el editor {sub}", c2, c2 == "alta",
                                                {"hive": hive, "key": f"{base}\\{sub}\\{ch}", "bits": bits}))
                    if len(children) <= 1 and not any(norm(o.publisher) == pub for o in others if o is not p):
                        out.append(Residual("registro", path, 0, "Clave del editor (sin otros programas)", "media", False,
                                            {"hive": hive, "key": f"{base}\\{sub}", "bits": bits}))
    # Entrada de desinstalación que quedó colgada
    if program_still_installed(p):
        out.append(Residual("registro", f"{p.reg_hive}\\{p.reg_path}", 0, "Entrada en 'Programas instalados'",
                            "alta", True, {"hive": p.reg_hive, "key": p.reg_path, "bits": p.reg_bits}))
    return out


def _enum_keys(k) -> list[str]:
    out, i = [], 0
    while True:
        try:
            out.append(winreg.EnumKey(k, i))
            i += 1
        except OSError:
            return out


_shortcut_cache: dict = {"t": 0, "data": []}


def list_shortcuts(force: bool = False) -> list[dict]:
    """Accesos directos del Escritorio y Menú Inicio (usuario y todos) con su destino."""
    if not force and time.time() - _shortcut_cache["t"] < 60:
        return _shortcut_cache["data"]
    kp = known_paths()
    dirs = [os.path.join(kp["USERPROFILE"], "Desktop"), os.path.join(kp["PUBLIC"], "Desktop"),
            os.path.join(kp["APPDATA"], r"Microsoft\Windows\Start Menu"),
            os.path.join(kp["PROGRAMDATA"], r"Microsoft\Windows\Start Menu"),
            os.path.join(kp["APPDATA"], r"Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar")]
    dirs = [d for d in dirs if os.path.isdir(d)]
    if not dirs:
        return []
    paths = ",".join("'" + d.replace("'", "''") + "'" for d in dirs)
    rows = run_ps_json(
        "$sh=New-Object -ComObject WScript.Shell;"
        f"Get-ChildItem -Path {paths} -Filter *.lnk -Recurse -Force -ErrorAction SilentlyContinue | "
        "ForEach-Object { try { $s=$sh.CreateShortcut($_.FullName); "
        "[pscustomobject]@{Path=$_.FullName; Target=$s.TargetPath} } catch {} }", timeout=120)
    drives = {d[0].upper() for d in _existing_drives()}
    for r in rows:
        t = r.get("Target") or ""
        r["broken"] = bool(t) and re.match(r"^[A-Za-z]:\\", t) is not None and t[0].upper() in drives and not os.path.exists(t)
    _shortcut_cache.update(t=time.time(), data=rows)
    return rows


def _existing_drives() -> list[str]:
    import string
    return [f"{c}:\\" for c in string.ascii_uppercase if os.path.exists(f"{c}:\\")]


def list_scheduled_tasks() -> list[dict]:
    return run_ps_json(
        "Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskPath -notlike '\\Microsoft\\*' } | "
        "ForEach-Object { [pscustomobject]@{Name=$_.TaskName; Path=$_.TaskPath; State=[string]$_.State; "
        "Author=$_.Author; Exec=(($_.Actions | ForEach-Object { $_.Execute + ' ' + $_.Arguments }) -join ' | ')} }",
        timeout=120)


def remove_residuals(items: list[Residual], quarantine=None, batch_id: str | None = None) -> tuple[int, int, list[str]]:
    """Elimina los residuos seleccionados con respaldo. Devuelve (bytes, cantidad, errores)."""
    from cleaner import safe_remove_file, safe_remove_tree
    freed = n = 0
    errors = []
    backups = data_dir() / "backups"
    for r in items:
        if not r.selected:
            continue
        try:
            if r.kind in ("carpeta", "archivo", "acceso_directo"):
                if is_protected_path(r.path):
                    errors.append(f"Protegido: {r.path}")
                    continue
                if quarantine and batch_id:
                    moved = quarantine.move(r.path, batch_id, "dir" if os.path.isdir(r.path) else "file")
                    if moved or not os.path.exists(r.path):
                        freed += moved
                        n += 1
                    else:
                        errors.append(f"No se pudo mover: {r.path}")
                else:
                    freed += safe_remove_tree(r.path) if os.path.isdir(r.path) else safe_remove_file(r.path)
                    n += 1
            elif r.kind == "registro":
                hive, key, bits = r.extra["hive"], r.extra["key"], r.extra.get("bits", 64)
                full = f"{HIVES[hive]}\\{key}"
                flag = "/reg:64" if bits == 64 else "/reg:32"
                bfile = str(backups / f"reg_{int(time.time() * 1000)}.reg")
                run_cmd(["reg", "export", full, bfile, "/y", flag])
                code, _o, err = run_cmd(["reg", "delete", full, "/f", flag])
                if code == 0:
                    n += 1
                    if quarantine and batch_id and os.path.exists(bfile):
                        quarantine.add_registry_backup(batch_id, bfile, full)
                else:
                    errors.append(f"Registro {full}: {err.strip()}")
            elif r.kind == "tarea":
                bfile = backups / f"task_{int(time.time() * 1000)}.xml"
                code, xml, _e = run_cmd(["schtasks", "/query", "/tn", r.path, "/xml"])
                if code == 0:
                    bfile.write_text(xml, encoding="utf-8")
                code, _o, err = run_cmd(["schtasks", "/delete", "/tn", r.path, "/f"])
                n += code == 0
                if code:
                    errors.append(f"Tarea {r.path}: {err.strip()}")
            elif r.kind == "servicio":
                bfile = str(backups / f"svc_{r.path}_{int(time.time())}.reg")
                run_cmd(["reg", "export", f"HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\{r.path}", bfile, "/y"])
                run_cmd(["sc", "stop", r.path])
                code, out, err = run_cmd(["sc", "delete", r.path])
                n += code == 0
                if code:
                    errors.append(f"Servicio {r.path}: {(out or err).strip()}")
                elif quarantine and batch_id:
                    quarantine.add_registry_backup(batch_id, bfile, r.path)
        except Exception as e:  # noqa: BLE001
            errors.append(f"{r.path}: {e}")
    return freed, n, errors


# ==========================================================================
# Carpetas huérfanas (de programas ya desinstalados)
# ==========================================================================
def find_orphan_folders(progs: list[Program], progress_cb=None, cancel: threading.Event | None = None,
                        min_size: int = 1024 * 1024) -> list[Residual]:
    """
    Carpetas en Program Files, ProgramData y AppData que no corresponden a
    ningún programa instalado, proceso, servicio ni app de la Store.
    """
    import psutil
    kp = known_paths()
    names = set()
    locs = set()
    for p in progs:
        for t in _program_tokens(p)[0]:
            names.add(t.lstrip("~"))
        if p.publisher:
            names.add(norm(p.publisher))
            first = norm(p.publisher.split()[0]) if p.publisher.split() else ""
            if len(first) >= 4:
                names.add(first)
        for cand in (p.base_dir, p.location, _path_from_cmd(p.icon), _path_from_cmd(p.uninstall)):
            if cand:
                locs.add(os.path.normcase(cand.rstrip("\\")))
    # Procesos y servicios en ejecución / registrados
    for pr in psutil.process_iter(["exe"]):
        try:
            if pr.info["exe"]:
                locs.add(os.path.normcase(os.path.dirname(pr.info["exe"])))
        except Exception:
            continue
    try:
        for s in psutil.win_service_iter():
            try:
                exe = _path_from_cmd(s.binpath())
                if exe:
                    locs.add(os.path.normcase(os.path.dirname(exe)))
            except Exception:
                continue
    except Exception:
        pass
    # Destinos de accesos directos y tareas
    for sc in list_shortcuts():
        if sc.get("Target"):
            locs.add(os.path.normcase(os.path.dirname(sc["Target"])))
    ignore = {norm(x) for x in ORPHAN_IGNORE}
    roots = [(kp["PROGRAMFILES"], "Archivos de programa"), (kp["PROGRAMFILES86"], "Archivos de programa (x86)"),
             (kp["PROGRAMDATA"], "ProgramData"), (kp["LOCALAPPDATA"], "AppData\\Local"),
             (kp["APPDATA"], "AppData\\Roaming"), (kp["LOCALLOW"], "AppData\\LocalLow"),
             (os.path.join(kp["LOCALAPPDATA"], "Programs"), "AppData\\Local\\Programs"),
             (kp["SYSTEMDRIVE"], "Raíz de " + kp["SYSTEMDRIVE"].rstrip("\\"))]
    out = []
    for root, label in roots:
        if not root or not os.path.isdir(root):
            continue
        try:
            entries = list(os.scandir(root))
        except OSError:
            continue
        for i, e in enumerate(entries):
            if cancel and cancel.is_set():
                return out
            if progress_cb and i % 10 == 0:
                progress_cb(f"Huérfanos en {label}: {e.name}")
            if not e.is_dir(follow_symlinks=False) or _is_junction(e.path):
                continue
            n = norm(e.name)
            low = e.name.lower()
            if root == kp["SYSTEMDRIVE"]:
                # En la raíz sólo se ignoran las carpetas de Windows; el resto (Riot Games, Games...) se revisa
                if low in ROOT_IGNORE or low.startswith(("$", ".", "python")):
                    continue
            elif not n or n in ignore or low.startswith(ORPHAN_IGNORE_PREFIX) or low in ORPHAN_IGNORE:
                continue
            path_nc = os.path.normcase(e.path)
            if any(l == path_nc or l.startswith(path_nc + "\\") or path_nc.startswith(l + "\\") for l in locs):
                continue
            if any(n == t or (len(t) >= 4 and len(n) >= 4 and (t.startswith(n) or n.startswith(t))) for t in names):
                continue
            size, files = folder_size(e.path)
            if size < min_size:
                continue
            try:
                mtime = _newest_mtime(e.path)
            except OSError:
                mtime = 0
            age_days = int((time.time() - mtime) / 86400) if mtime else 9999
            # Algo modificado hace poco probablemente lo usa algo vivo -> confianza media
            conf = "alta" if age_days > 60 else "media"
            out.append(Residual("carpeta", e.path, size,
                                f"{label} · {files} archivos · modificado hace {age_days} días",
                                conf, False, {"age": age_days, "root": label}))
    out.sort(key=lambda r: r.size, reverse=True)
    return out


def _is_junction(path: str) -> bool:
    try:
        return bool(os.lstat(path).st_file_attributes & 0x400)  # type: ignore[attr-defined]
    except (OSError, AttributeError):
        return False


def _newest_mtime(path: str, limit: int = 3000) -> float:
    newest = os.stat(path).st_mtime
    n = 0
    for root, dirs, files in os.walk(path):
        for f in files:
            try:
                m = os.stat(os.path.join(root, f)).st_mtime
                newest = max(newest, m)
            except OSError:
                pass
            n += 1
            if n >= limit:
                return newest
    return newest


def broken_shortcuts() -> list[Residual]:
    return [Residual("acceso_directo", s["Path"], 0, f"→ {s.get('Target')}") for s in list_shortcuts(True) if s.get("broken")]
