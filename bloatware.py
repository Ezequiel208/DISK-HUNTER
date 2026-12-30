# -*- coding: utf-8 -*-
"""
bloatware.py - Detección y eliminación de apps preinstaladas (AppX/UWP),
OneDrive, y ajustes de publicidad/telemetría con respaldo para revertir.
"""
from __future__ import annotations

import fnmatch
import os
from dataclasses import dataclass

from config import RISK_REVIEW, load_bloatware_db
from utils import (data_dir, expand, folder_size, get_logger, is_admin, load_json, ps_quote, run_cmd,
                   run_ps, run_ps_json, save_json)

try:
    import winreg  # type: ignore
except ImportError:
    winreg = None

log = get_logger()


@dataclass
class AppxApp:
    name: str               # Name del paquete
    display: str            # nombre amigable
    full_name: str
    family: str
    location: str
    version: str
    risk: str
    category: str
    desc: str
    size: int = 0
    data_size: int = 0
    provisioned: str = ""   # PackageName del paquete aprovisionado (se reinstala en usuarios nuevos)
    catalogued: bool = True
    selected: bool = False


def _match(name: str, pattern: str) -> bool:
    return fnmatch.fnmatch(name.lower(), pattern.lower())


def list_bloatware(progress_cb=None, compute_sizes: bool = True) -> list[AppxApp]:
    db = load_bloatware_db()
    never = load_json_never()
    all_users = "-AllUsers" if is_admin() else ""
    rows = run_ps_json(
        f"Get-AppxPackage {all_users} -ErrorAction SilentlyContinue | Select-Object Name,PackageFullName,"
        "PackageFamilyName,InstallLocation,NonRemovable,IsFramework,@{n='Sig';e={[string]$_.SignatureKind}},Version",
        timeout=180)
    prov = {}
    if is_admin():
        for r in run_ps_json("Get-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue | "
                             "Select-Object DisplayName,PackageName", timeout=180):
            prov[(r.get("DisplayName") or "").lower()] = r.get("PackageName") or ""
    apps: dict[str, AppxApp] = {}
    pkgs_dir = os.path.join(expand("{LOCALAPPDATA}"), "Packages")
    for i, r in enumerate(rows):
        name = r.get("Name") or ""
        if not name or r.get("IsFramework") or r.get("NonRemovable"):
            continue
        if any(_match(name, n) for n in never):
            continue
        entry = next((e for e in db if _match(name, e["match"])), None)
        if entry is None:
            # No catalogada: sólo se ofrecen apps de terceros de la Store
            if (r.get("Sig") or "").lower() not in ("store", "developer"):
                continue
            entry = {"name": name, "risk": RISK_REVIEW, "cat": "Otras apps (no catalogadas)",
                     "desc": "App de la Store instalada (no está en la base). Revisá si la usás."}
            catalogued = False
        else:
            catalogued = True
        if name in apps:
            continue
        a = AppxApp(name=name, display=entry["name"], full_name=r.get("PackageFullName") or "",
                    family=r.get("PackageFamilyName") or "", location=r.get("InstallLocation") or "",
                    version=r.get("Version") or "", risk=entry["risk"], category=entry["cat"],
                    desc=entry["desc"], provisioned=prov.get(name.lower(), ""), catalogued=catalogued)
        if compute_sizes:
            if progress_cb:
                progress_cb(f"Midiendo {a.display}...", i / max(1, len(rows)))
            if a.location and os.path.isdir(a.location):
                a.size = folder_size(a.location)[0]
            dd = os.path.join(pkgs_dir, a.family)
            if a.family and os.path.isdir(dd):
                a.data_size = folder_size(dd)[0]
        apps[name] = a
    # Aprovisionados que no están instalados para el usuario (igual ocupan disco)
    for dname, pkg in prov.items():
        if any(a.name.lower() == dname for a in apps.values()):
            continue
        entry = next((e for e in db if _match(dname, e["match"])), None)
        if entry and not any(_match(dname, n) for n in never):
            apps[dname] = AppxApp(name=dname, display=entry["name"] + " (sólo aprovisionado)", full_name="",
                                  family="", location="", version="", risk=entry["risk"], category=entry["cat"],
                                  desc=entry["desc"] + " Está aprovisionado: se instala en cada usuario nuevo.",
                                  provisioned=pkg)
    order = {"seguro": 0, "revisar": 1, "avanzado": 2}
    return sorted(apps.values(), key=lambda a: (order.get(a.risk, 3), a.category, a.display))


def load_json_never() -> list[str]:
    from config import _cfg
    return load_json(_cfg("bloatware.json"), {}).get("never", [])


def remove_app(app: AppxApp, remove_provisioned: bool = True) -> tuple[bool, str]:
    """Desinstala para todos los usuarios y, opcionalmente, quita el aprovisionado."""
    msgs = []
    ok = True
    if app.full_name:
        flag = "-AllUsers" if is_admin() else ""
        code, out, err = run_ps(f"Remove-AppxPackage -Package {ps_quote(app.full_name)} {flag} -ErrorAction Stop; 'OK'",
                                timeout=600)
        if "OK" not in out:
            # Reintento sólo para el usuario actual
            code, out, err2 = run_ps(f"Get-AppxPackage -Name {ps_quote(app.name)} | Remove-AppxPackage -ErrorAction Stop; 'OK'",
                                     timeout=600)
            if "OK" not in out:
                ok = False
                msgs.append((err or err2).strip().splitlines()[0] if (err or err2) else "Error al quitar el paquete")
    if remove_provisioned and app.provisioned and is_admin():
        code, out, err = run_ps(f"Remove-AppxProvisionedPackage -Online -PackageName {ps_quote(app.provisioned)} "
                                "-ErrorAction SilentlyContinue | Out-Null; 'OK'", timeout=600)
        if "OK" not in out:
            msgs.append("No se pudo quitar el aprovisionado")
    log.info("Bloatware %s: %s %s", app.name, "OK" if ok else "ERROR", msgs)
    return ok, "; ".join(msgs) if msgs else "Eliminada"


# --------------------------------------------------------------------------
# OneDrive (programa Win32, no AppX)
# --------------------------------------------------------------------------
def onedrive_info() -> dict:
    cands = [os.path.join(expand("{LOCALAPPDATA}"), r"Microsoft\OneDrive"),
             os.path.join(expand("{PROGRAMFILES}"), "Microsoft OneDrive"),
             os.path.join(expand("{PROGRAMFILES86}"), "Microsoft OneDrive")]
    found = [c for c in cands if os.path.isfile(os.path.join(c, "OneDrive.exe"))]
    size = sum(folder_size(c)[0] for c in found)
    linked = False
    if winreg:
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\OneDrive\Accounts\Personal") as k:
                linked = bool(winreg.QueryValueEx(k, "UserFolder")[0])
        except OSError:
            pass
    autostart = False
    if winreg:
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run") as k:
                winreg.QueryValueEx(k, "OneDrive")
                autostart = True
        except OSError:
            pass
    return {"installed": bool(found), "paths": found, "size": size, "linked": linked, "autostart": autostart}


def onedrive_unlink() -> str:
    """Cierra OneDrive y lo saca del inicio. Los archivos locales quedan intactos."""
    run_cmd(["taskkill", "/f", "/im", "OneDrive.exe"])
    if winreg:
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", 0,
                                winreg.KEY_SET_VALUE) as k:
                winreg.DeleteValue(k, "OneDrive")
        except OSError:
            pass
    return "OneDrive cerrado y quitado del inicio. Tus archivos siguen en la carpeta OneDrive."


def onedrive_uninstall() -> str:
    run_cmd(["taskkill", "/f", "/im", "OneDrive.exe"])
    for p in (os.path.join(expand("{WINDIR}"), "System32", "OneDriveSetup.exe"),
              os.path.join(expand("{WINDIR}"), "SysWOW64", "OneDriveSetup.exe")):
        if os.path.isfile(p):
            code, _o, _e = run_cmd([p, "/uninstall"], timeout=600)
            if code == 0:
                return "OneDrive desinstalado. La carpeta con tus archivos no se borró."
    code, out, err = run_cmd(["winget", "uninstall", "--id", "Microsoft.OneDrive", "--silent",
                              "--accept-source-agreements"], timeout=600)
    if code == 0:
        return "OneDrive desinstalado con winget."
    return "No se pudo desinstalar OneDrive automáticamente. Probá desde Configuración > Aplicaciones."


# --------------------------------------------------------------------------
# Ajustes (publicidad, telemetría, widgets...) con respaldo
# --------------------------------------------------------------------------
def list_tweaks() -> list[dict]:
    from config import _cfg
    return load_json(_cfg("bloatware.json"), {}).get("tweaks", [])


def _open(hive: str, key: str, write: bool = False):
    h = winreg.HKEY_LOCAL_MACHINE if hive == "HKLM" else winreg.HKEY_CURRENT_USER
    access = (winreg.KEY_ALL_ACCESS if write else winreg.KEY_READ) | winreg.KEY_WOW64_64KEY
    if write:
        return winreg.CreateKeyEx(h, key, 0, access)
    return winreg.OpenKey(h, key, 0, access)


def _get(hive, key, name):
    try:
        with _open(hive, key) as k:
            return winreg.QueryValueEx(k, name)[0]
    except OSError:
        return None


def tweak_applied(t: dict) -> bool:
    if not winreg:
        return False
    return all(_get(h, k, n) == v for h, k, n, v in t.get("set", []))


def apply_tweak(t: dict) -> tuple[bool, str]:
    if not winreg:
        return False, "Sólo Windows"
    if any(h == "HKLM" for h, *_ in t.get("set", [])) and not is_admin():
        return False, "Requiere administrador"
    bpath = data_dir() / "tweaks_backup.json"
    backup = load_json(bpath, {})
    if t["id"] not in backup:  # guarda el estado ORIGINAL una sola vez
        backup[t["id"]] = {"values": [[h, k, n, _get(h, k, n)] for h, k, n, _v in t.get("set", [])],
                           "services": {s: _service_start(s) for s in t.get("services", {})}}
        save_json(bpath, backup)
    errors = []
    for h, k, n, v in t.get("set", []):
        try:
            with _open(h, k, True) as key:
                winreg.SetValueEx(key, n, 0, winreg.REG_DWORD, int(v))
        except OSError as e:
            errors.append(f"{k}\\{n}: {e}")
    for svc, start in t.get("services", {}).items():
        from services import set_start_type, stop_service
        set_start_type(svc, start)
        if start == "disabled":
            stop_service(svc)
    return not errors, "Aplicado" if not errors else "; ".join(errors[:3])


def revert_tweak(t: dict) -> tuple[bool, str]:
    bpath = data_dir() / "tweaks_backup.json"
    backup = load_json(bpath, {})
    b = backup.get(t["id"])
    if not b:
        return False, "No hay respaldo de este ajuste"
    for h, k, n, old in b["values"]:
        try:
            with _open(h, k, True) as key:
                if old is None:
                    try:
                        winreg.DeleteValue(key, n)
                    except OSError:
                        pass
                else:
                    winreg.SetValueEx(key, n, 0, winreg.REG_DWORD, int(old))
        except OSError:
            pass
    for svc, start in b.get("services", {}).items():
        if start:
            from services import set_start_type
            set_start_type(svc, start)
    del backup[t["id"]]
    save_json(bpath, backup)
    return True, "Revertido al estado original"


def _service_start(name: str) -> str | None:
    try:
        import psutil
        return psutil.win_service_get(name).start_type()
    except Exception:
        return None
