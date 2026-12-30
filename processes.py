# -*- coding: utf-8 -*-
"""
processes.py - Gestor de procesos en tiempo real: CPU, RAM, disco, conexiones,
firma digital, clasificación (sistema / aplicación / segundo plano /
sospechoso) y programas de inicio automático (habilitar/deshabilitar con el
mismo mecanismo que usa el Administrador de tareas).
"""
from __future__ import annotations

import ctypes
import os
import re
import threading
import time
from dataclasses import dataclass, field

from config import RISKY_EXTENSIONS, SUSPICIOUS_DIRS, SYSTEM_NAME_IMPERSONATION, load_processes_db
from utils import (IS_WINDOWS, data_dir, expand, get_logger, known_paths, load_json, ps_quote, run_cmd,
                   run_ps_json, save_json)

try:
    import winreg  # type: ignore
except ImportError:
    winreg = None

log = get_logger()


@dataclass
class ProcInfo:
    pid: int
    name: str
    exe: str = ""
    cpu: float = 0.0
    ram: int = 0
    disk_rate: float = 0.0        # bytes/s lectura+escritura
    conns: int = 0
    user: str = ""
    parent: str = ""
    parent_pid: int | None = None
    kind: str = "Segundo plano"
    desc: str = ""
    signer: str = ""
    signed: str = ""             # Valid / NotSigned / HashMismatch / ...
    critical: bool = False
    flags: list = field(default_factory=list)
    cmdline: str = ""
    started: float = 0.0


# --------------------------------------------------------------------------
# Firma digital (cacheada en disco, se consulta en lote por PowerShell)
# --------------------------------------------------------------------------
class SignatureCache:
    def __init__(self):
        self.path = data_dir() / "signatures.json"
        self.data: dict = load_json(self.path, {})
        self.lock = threading.Lock()
        self.pending: set[str] = set()
        self.running = False

    def get(self, exe: str) -> tuple[str, str] | None:
        if not exe:
            return None
        k = os.path.normcase(exe)
        v = self.data.get(k)
        if v:
            try:
                if v[2] == int(os.path.getmtime(exe)):
                    return v[0], v[1]
            except OSError:
                return v[0], v[1]
        with self.lock:
            self.pending.add(exe)
        return None

    def resolve_pending(self) -> None:
        """Verifica firmas pendientes (en un hilo). Hasta 60 por tanda."""
        if self.running:
            return
        with self.lock:
            batch = list(self.pending)[:60]
            self.pending -= set(batch)
        if not batch:
            return
        self.running = True
        try:
            arr = ",".join(ps_quote(p) for p in batch if os.path.isfile(p))
            rows = [] if not arr else run_ps_json(
                f"@({arr}) | ForEach-Object {{ $s=Get-AuthenticodeSignature -LiteralPath $_ -ErrorAction SilentlyContinue; "
                "[pscustomobject]@{P=$_; S=[string]$s.Status; "
                "N=if($s.SignerCertificate){$s.SignerCertificate.GetNameInfo('SimpleName',$false)}else{''}} }",
                timeout=180)
            got = {os.path.normcase(r.get("P") or "") for r in rows}
            for p in batch:  # los que PowerShell no pudo verificar no quedan "pendientes" para siempre
                if os.path.normcase(p) not in got:
                    try:
                        mt = int(os.path.getmtime(p))
                    except OSError:
                        mt = 0
                    self.data[os.path.normcase(p)] = ["Desconocida", "", mt]
            for r in rows:
                p = r.get("P") or ""
                try:
                    mt = int(os.path.getmtime(p))
                except OSError:
                    mt = 0
                self.data[os.path.normcase(p)] = [r.get("S") or "", r.get("N") or "", mt]
            save_json(self.path, self.data)
        finally:
            self.running = False


SIGNATURES = SignatureCache()


def _visible_window_pids() -> set[int]:
    """PIDs que tienen ventanas visibles con título (= aplicaciones activas)."""
    pids: set[int] = set()
    if not IS_WINDOWS:
        return pids
    user32 = ctypes.windll.user32
    WNDENUMPROC = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)

    def cb(hwnd, _l):
        if user32.IsWindowVisible(hwnd) and user32.GetWindowTextLengthW(hwnd) > 0 and not user32.GetWindow(hwnd, 4):
            pid = ctypes.c_ulong()
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            pids.add(pid.value)
        return True
    user32.EnumWindows(WNDENUMPROC(cb), 0)
    return pids


class ProcessMonitor:
    """Toma 'fotos' sucesivas de los procesos y calcula tasas (CPU, disco)."""

    def __init__(self):
        import psutil
        self.psutil = psutil
        self.ncpu = psutil.cpu_count() or 1
        self.prev_io: dict[int, tuple[float, int]] = {}
        self.db = load_processes_db()
        self.sus_dirs = [os.path.normcase(expand(d)) for d in SUSPICIOUS_DIRS if expand(d)]
        kp = known_paths()
        self.windir = os.path.normcase(kp["WINDIR"])
        self.sys_dirs = [os.path.normcase(os.path.join(kp["WINDIR"], d)) for d in ("System32", "SysWOW64")]
        self.pf = [os.path.normcase(kp["PROGRAMFILES"]), os.path.normcase(kp["PROGRAMFILES86"])]
        self.conn_counts: dict[int, int] = {}
        self._last_conn = 0.0

    def _conn_counts(self) -> dict[int, int]:
        if time.time() - self._last_conn < 5:
            return self.conn_counts
        counts: dict[int, int] = {}
        try:
            for c in self.psutil.net_connections(kind="inet"):
                if c.pid and c.status == "ESTABLISHED":
                    counts[c.pid] = counts.get(c.pid, 0) + 1
        except Exception:
            pass
        self.conn_counts = counts
        self._last_conn = time.time()
        return counts

    def snapshot(self) -> list[ProcInfo]:
        ps = self.psutil
        now = time.time()
        windows = _visible_window_pids()
        conns = self._conn_counts()
        names = {}
        out = []
        attrs = ["pid", "name", "exe", "memory_info", "username", "ppid", "create_time", "cmdline"]
        procs = list(ps.process_iter(attrs))
        for p in procs:
            names[p.pid] = p.info.get("name") or ""
        for p in procs:
            info = p.info
            try:
                cpu = p.cpu_percent(None) / self.ncpu
            except (ps.NoSuchProcess, ps.AccessDenied):
                cpu = 0.0
            disk = 0.0
            try:
                io = p.io_counters()
                tot = io.read_bytes + io.write_bytes
                prev = self.prev_io.get(p.pid)
                if prev and now > prev[0]:
                    disk = max(0.0, (tot - prev[1]) / (now - prev[0]))
                self.prev_io[p.pid] = (now, tot)
            except (ps.NoSuchProcess, ps.AccessDenied, AttributeError):
                pass
            name = info.get("name") or "?"
            mem = info.get("memory_info")
            cmd = info.get("cmdline") or []
            pi = ProcInfo(pid=p.pid, name=name, exe=info.get("exe") or "", cpu=cpu,
                          ram=mem.rss if mem else 0, disk_rate=disk, conns=conns.get(p.pid, 0),
                          user=(info.get("username") or "").split("\\")[-1],
                          parent_pid=info.get("ppid"), parent=names.get(info.get("ppid"), ""),
                          cmdline=" ".join(cmd)[:500] if isinstance(cmd, list) else "",
                          started=info.get("create_time") or 0)
            self._classify(pi, windows)
            out.append(pi)
        # Limpia contadores de procesos que ya no existen
        alive = {p.pid for p in out}
        self.prev_io = {k: v for k, v in self.prev_io.items() if k in alive}
        if SIGNATURES.pending:
            threading.Thread(target=SIGNATURES.resolve_pending, daemon=True).start()
        return out

    def _classify(self, pi: ProcInfo, windows: set[int]) -> None:
        lname = pi.name.lower()
        known = self.db.get(lname)
        exe_nc = os.path.normcase(pi.exe) if pi.exe else ""
        exe_dir = os.path.dirname(exe_nc)
        if known:
            pi.desc = known.get("desc", "")
            pi.critical = bool(known.get("critical"))
        sig = SIGNATURES.get(pi.exe) if pi.exe else None
        if sig:
            pi.signed, pi.signer = sig
        # Tipo
        if pi.pid in (0, 4) or (known and known.get("type") == "sistema" and
                                (not pi.exe or exe_nc.startswith(self.windir))):
            pi.kind = "Sistema"
        elif known and known.get("type") == "servicio":
            pi.kind = "Servicio"
        elif pi.pid in windows:
            pi.kind = "Aplicación"
        elif exe_nc.startswith(self.windir):
            pi.kind = "Sistema"
        else:
            pi.kind = "Segundo plano"
        # Señales de sospecha
        flags = []
        if known and known.get("path") and pi.exe:
            expected = os.path.normcase(expand(known["path"]))
            if not exe_nc.startswith(expected):
                flags.append(f"{pi.name} fuera de su carpeta normal ({os.path.dirname(pi.exe)})")
        elif lname in SYSTEM_NAME_IMPERSONATION and pi.exe and not exe_nc.startswith(self.windir):
            flags.append("Nombre de proceso de sistema en ubicación no estándar")
        if exe_dir and not exe_nc.startswith(self.windir) and not any(exe_nc.startswith(p) for p in self.pf):
            for d in self.sus_dirs:
                if exe_dir == d or (exe_dir.startswith(d + os.sep) and exe_dir.count(os.sep) - d.count(os.sep) <= 1):
                    flags.append("Se ejecuta desde una ubicación típica de malware")
                    break
        if re.search(r"\.(pdf|doc|docx|jpg|png|txt|mp3|mp4)\.exe$", lname):
            flags.append("Doble extensión")
        if pi.exe and not os.path.exists(pi.exe):
            flags.append("El ejecutable fue borrado después de iniciarse")
        if pi.signed and pi.signed not in ("Valid",) and pi.signed != "UnknownError" and flags:
            flags.append(f"Firma: {pi.signed}")
        if re.fullmatch(r"[a-z0-9]{12,}\.exe", lname) and sum(c.isdigit() for c in lname) > 4 and not known:
            flags.append("Nombre aleatorio")
        pi.flags = flags
        if flags and not (pi.signed == "Valid" and len(flags) == 1 and "ubicación típica" in flags[0]):
            pi.kind = "Sospechoso"


def kill_process(pid: int, tree: bool = False) -> tuple[bool, str]:
    import psutil
    db = load_processes_db()
    try:
        p = psutil.Process(pid)
        if db.get(p.name().lower(), {}).get("critical") or pid in (0, 4):
            return False, f"{p.name()} es un proceso crítico del sistema. Finalizarlo cuelga Windows."
        if pid == os.getpid():
            return False, "No se puede finalizar Disk Hunter desde sí mismo."
        procs = p.children(recursive=True) + [p] if tree else [p]
        for pr in procs:
            try:
                pr.terminate()
            except psutil.NoSuchProcess:
                pass
        gone, alive = psutil.wait_procs(procs, timeout=3)
        for pr in alive:
            try:
                pr.kill()
            except psutil.NoSuchProcess:
                pass
        return True, f"Finalizado {p.name()} ({pid})"
    except psutil.NoSuchProcess:
        return True, "El proceso ya no existe."
    except psutil.AccessDenied:
        code, out, err = run_cmd(["taskkill", "/f", "/pid", str(pid)] + (["/t"] if tree else []))
        return code == 0, (out or err).strip() or "Acceso denegado"


# --------------------------------------------------------------------------
# Inicio automático
# --------------------------------------------------------------------------
@dataclass
class StartupEntry:
    name: str
    command: str
    location: str          # texto amigable
    source: str            # run | folder | task
    enabled: bool = True
    hive: str = ""
    key: str = ""
    approved_key: str = ""
    path: str = ""
    exists: bool = True
    publisher: str = ""


RUN_LOCATIONS = [
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run", 64, r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"),
    ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", 64, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"),
    ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", 32, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32"),
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\RunOnce", 64, ""),
    ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", 64, ""),
]


def _hk(h):
    return winreg.HKEY_LOCAL_MACHINE if h == "HKLM" else winreg.HKEY_CURRENT_USER


def _approved_state(hive: str, approved_key: str, name: str) -> bool:
    if not approved_key:
        return True
    try:
        with winreg.OpenKey(_hk(hive), approved_key, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
            data = winreg.QueryValueEx(k, name)[0]
            return not (isinstance(data, bytes) and data and data[0] & 1)  # impar = deshabilitado
    except OSError:
        return True


def list_startup() -> list[StartupEntry]:
    from programs import _path_from_cmd
    out: list[StartupEntry] = []
    if winreg:
        for hive, key, bits, approved in RUN_LOCATIONS:
            view = winreg.KEY_WOW64_64KEY if bits == 64 else winreg.KEY_WOW64_32KEY
            try:
                k = winreg.OpenKey(_hk(hive), key, 0, winreg.KEY_READ | view)
            except OSError:
                continue
            with k:
                i = 0
                while True:
                    try:
                        name, val, _t = winreg.EnumValue(k, i)
                    except OSError:
                        break
                    i += 1
                    cmd = str(val)
                    exe = _path_from_cmd(cmd)
                    out.append(StartupEntry(name=name, command=cmd,
                                            location=f"{hive}\\...\\{key.split(chr(92))[-1]}" + (" (32 bits)" if bits == 32 else ""),
                                            source="run", enabled=_approved_state(hive, approved, name),
                                            hive=hive, key=key, approved_key=approved, path=exe,
                                            exists=bool(exe) or not re.search(r"[a-z]:\\", cmd, re.I)))
    kp = known_paths()
    for folder, hive in ((os.path.join(kp["APPDATA"], r"Microsoft\Windows\Start Menu\Programs\Startup"), "HKCU"),
                         (os.path.join(kp["PROGRAMDATA"], r"Microsoft\Windows\Start Menu\Programs\StartUp"), "HKLM")):
        if not os.path.isdir(folder):
            continue
        for f in os.listdir(folder):
            if f.lower() == "desktop.ini":
                continue
            ak = (r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder" if hive == "HKCU"
                  else r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder")
            out.append(StartupEntry(name=f, command=os.path.join(folder, f), location="Carpeta Inicio",
                                    source="folder", enabled=_approved_state(hive, ak, f) if winreg else True,
                                    hive=hive, approved_key=ak, path=os.path.join(folder, f)))
    # Tareas programadas que arrancan al iniciar sesión (fuera de \Microsoft\)
    rows = run_ps_json(
        "Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskPath -notlike '\\Microsoft\\*' -and "
        "($_.Triggers | Where-Object { $_.CimClass.CimClassName -match 'Logon|Boot' }) } | ForEach-Object { "
        "[pscustomobject]@{N=$_.TaskName; P=$_.TaskPath; S=[string]$_.State; "
        "E=(($_.Actions | ForEach-Object { $_.Execute + ' ' + $_.Arguments }) -join ' | ')} }", timeout=120)
    for r in rows:
        exe = _path_from_cmd(r.get("E") or "")
        out.append(StartupEntry(name=r.get("N") or "", command=r.get("E") or "", location=f"Tarea {r.get('P')}",
                                source="task", enabled=(r.get("S") or "").lower() != "disabled",
                                path=(r.get("P") or "\\") + (r.get("N") or ""), exists=bool(exe) or True))
    return out


def set_startup_enabled(e: StartupEntry, enabled: bool) -> tuple[bool, str]:
    if e.source == "task":
        code, out, err = run_cmd(["schtasks", "/change", "/tn", e.path, "/enable" if enabled else "/disable"])
        return code == 0, (out or err).strip()
    if not e.approved_key:
        return False, "Las entradas RunOnce no se pueden deshabilitar (se ejecutan una sola vez)."
    try:
        with winreg.CreateKeyEx(_hk(e.hive), e.approved_key, 0, winreg.KEY_ALL_ACCESS | winreg.KEY_WOW64_64KEY) as k:
            if enabled:
                data = bytes([2]) + bytes(11)
            else:
                ft = int((time.time() + 11644473600) * 10_000_000)
                data = bytes([3, 0, 0, 0]) + ft.to_bytes(8, "little")
            winreg.SetValueEx(k, e.name, 0, winreg.REG_BINARY, data)
        return True, "Habilitado" if enabled else "Deshabilitado (igual que en el Administrador de tareas)"
    except OSError as ex:
        return False, str(ex)


def delete_startup(e: StartupEntry) -> tuple[bool, str]:
    """Borra una entrada de inicio (respaldando el valor)."""
    bpath = data_dir() / "startup_deleted.json"
    backup = load_json(bpath, [])
    backup.append({"name": e.name, "command": e.command, "hive": e.hive, "key": e.key, "source": e.source,
                   "fecha": time.strftime("%Y-%m-%d %H:%M:%S")})
    save_json(bpath, backup)
    if e.source == "run":
        try:
            with winreg.OpenKey(_hk(e.hive), e.key, 0, winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY) as k:
                winreg.DeleteValue(k, e.name)
            return True, "Entrada eliminada (respaldada)"
        except OSError as ex:
            return False, str(ex)
    if e.source == "folder":
        try:
            os.remove(e.path)
            return True, "Acceso directo eliminado"
        except OSError as ex:
            return False, str(ex)
    code, out, err = run_cmd(["schtasks", "/delete", "/tn", e.path, "/f"])
    return code == 0, (out or err).strip()


def is_risky_file(name: str) -> bool:
    return os.path.splitext(name)[1].lower() in RISKY_EXTENSIONS
