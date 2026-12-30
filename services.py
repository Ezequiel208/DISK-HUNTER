# -*- coding: utf-8 -*-
"""
services.py - Gestor de servicios de Windows: listado con clasificación,
cambio de tipo de inicio, iniciar/detener, perfiles de optimización con
respaldo y detección de servicios huérfanos.
"""
from __future__ import annotations

import os
import time
from dataclasses import dataclass

from config import load_services_db
from utils import data_dir, get_logger, known_paths, load_json, now_str, run_cmd, run_ps_json, save_json

log = get_logger()

PROFILES = {"max_rendimiento": "Máximo rendimiento", "equilibrado": "Equilibrado",
            "ahorro": "Máximo ahorro de recursos"}
CATEGORY_LABELS = {"esencial": "Esencial", "seguro": "Seguro desactivar", "opcional": "Opcional",
                   "peligroso": "Peligroso", "terceros": "De terceros", "sistema": "Sistema (no catalogado)",
                   "huerfano": "Huérfano"}
START_MAP = {"auto": "auto", "automatic": "auto", "manual": "demand", "demand": "demand", "disabled": "disabled",
             "delayed-auto": "delayed-auto"}
START_LABELS = {"automatic": "Automático", "manual": "Manual", "disabled": "Deshabilitado"}
STATUS_LABELS = {"running": "En ejecución", "stopped": "Detenido", "paused": "Pausado",
                 "start_pending": "Iniciando", "stop_pending": "Deteniendo"}


@dataclass
class Service:
    name: str
    display: str
    status: str
    start_type: str
    binpath: str
    pid: int | None
    description: str
    username: str
    category: str = "sistema"
    note: str = ""
    cond: str = ""
    ram: int = 0
    shared: int = 1           # cuántos servicios comparten el proceso
    orphan: bool = False
    profiles: dict | None = None


def _exe_from_binpath(bp: str) -> str:
    if not bp:
        return ""
    bp = os.path.expandvars(bp.strip())
    if bp.startswith('"'):
        return bp[1:].split('"', 1)[0]
    low = bp.lower()
    i = low.find(".exe")
    return bp[:i + 4] if i >= 0 else bp.split(" ")[0]


def list_services() -> list[Service]:
    import psutil
    db = load_services_db().get("services", {})
    db_lower = {k.lower(): v for k, v in db.items()}
    windir = known_paths()["WINDIR"].lower()
    out = []
    pid_count: dict[int, int] = {}
    raw = []
    for s in psutil.win_service_iter():
        try:
            d = s.as_dict()
        except Exception:
            continue
        raw.append(d)
        if d.get("pid"):
            pid_count[d["pid"]] = pid_count.get(d["pid"], 0) + 1
    for d in raw:
        name = d.get("name") or ""
        base = name.split("_")[0] if "_" in name and name.split("_")[-1].isalnum() and len(name.split("_")[-1]) >= 4 else name
        info = db_lower.get(name.lower()) or db_lower.get(base.lower())
        svc = Service(name=name, display=d.get("display_name") or name, status=d.get("status") or "",
                      start_type=d.get("start_type") or "", binpath=d.get("binpath") or "", pid=d.get("pid"),
                      description=(d.get("description") or "").strip(), username=d.get("username") or "")
        exe = _exe_from_binpath(svc.binpath)
        if info:
            svc.category = info["category"]
            svc.note = info.get("desc", "")
            svc.cond = info.get("cond", "")
            svc.profiles = info.get("profiles") or {}
        elif exe.lower().startswith(windir):
            svc.category = "sistema"
        else:
            svc.category = "terceros"
        # Huérfano: el ejecutable ya no existe (programa desinstalado)
        if exe and ("\\" in exe) and not os.path.exists(exe) and not exe.lower().startswith(windir):
            svc.orphan = True
            svc.category = "huerfano"
            svc.note = "El ejecutable del servicio no existe: probablemente quedó de un programa desinstalado."
        if svc.pid:
            svc.shared = pid_count.get(svc.pid, 1)
            try:
                svc.ram = psutil.Process(svc.pid).memory_info().rss
            except Exception:
                svc.ram = 0
        if not svc.note:
            svc.note = svc.description
        out.append(svc)
    return sorted(out, key=lambda s: s.display.lower())


def set_start_type(name: str, start: str) -> tuple[bool, str]:
    st = START_MAP.get(start, start)
    code, out, err = run_cmd(["sc", "config", name, "start=", st])
    ok = code == 0
    if not ok:
        # Algunos servicios (por usuario o protegidos) sólo aceptan cambio por registro
        val = {"auto": 2, "demand": 3, "disabled": 4}.get(st)
        if val is not None:
            code2, _o, err2 = run_cmd(["reg", "add", f"HKLM\\SYSTEM\\CurrentControlSet\\Services\\{name}",
                                       "/v", "Start", "/t", "REG_DWORD", "/d", str(val), "/f"])
            ok = code2 == 0
            err = err2 if not ok else ""
    log.info("Servicio %s -> %s (%s)", name, st, "OK" if ok else err)
    return ok, (out or err).strip()


def start_service(name: str) -> tuple[bool, str]:
    code, out, err = run_cmd(["net", "start", name], timeout=120)
    return code == 0, (out or err).strip()


def stop_service(name: str) -> tuple[bool, str]:
    code, out, err = run_cmd(["net", "stop", name, "/y"], timeout=120)
    return code == 0, (out or err).strip()


def restart_service(name: str) -> tuple[bool, str]:
    stop_service(name)
    time.sleep(1)
    return start_service(name)


def has_real_printer() -> bool:
    rows = run_ps_json("Get-Printer -ErrorAction SilentlyContinue | Select-Object Name,PortName", timeout=60)
    virtual = ("pdf", "xps", "onenote", "fax", "anydesk", "send to")
    for r in rows:
        n = (r.get("Name") or "").lower()
        port = (r.get("PortName") or "").lower()
        if not any(v in n for v in virtual) and port not in ("portprompt:", "nul:", "file:"):
            return True
    return False


def suggestions(services: list[Service]) -> list[dict]:
    """Sugerencias automáticas con ahorro estimado de RAM."""
    out = []
    printer = None
    for s in services:
        if s.category == "huerfano":
            out.append({"service": s, "action": "eliminar",
                        "text": f"'{s.display}' apunta a un ejecutable que ya no existe. Se puede eliminar.",
                        "ram": s.ram})
            continue
        if s.category not in ("seguro", "opcional"):
            continue
        if s.start_type == "disabled":
            continue
        if s.name.lower() in ("spooler", "printnotify"):
            if printer is None:
                printer = has_real_printer()
            if printer:
                continue
            text = (f"'{s.display}' puede desactivarse: no se detectó ninguna impresora física"
                    " (ojo: 'Imprimir a PDF' también lo usa).")
        elif s.category == "seguro":
            text = f"'{s.display}' es seguro de desactivar. {s.cond}"
        else:
            if s.status != "running":
                continue
            text = f"'{s.display}' es opcional: {s.cond}"
        ram = s.ram // max(1, s.shared) if s.status == "running" else 0
        if ram:
            text += f" (ahorro estimado ~{ram / 1048576:.0f} MB de RAM)"
        out.append({"service": s, "action": "disabled" if s.category == "seguro" else "manual", "text": text, "ram": ram})
    out.sort(key=lambda x: (x["action"] != "eliminar", -x["ram"]))
    return out


def apply_profile(profile: str, services: list[Service] | None = None, progress_cb=None) -> dict:
    """Aplica un perfil guardando el estado anterior de cada servicio para poder revertir."""
    services = services or list_services()
    changes = []
    backup = []
    for s in services:
        target = (s.profiles or {}).get(profile)
        if not target or s.category in ("esencial", "peligroso"):
            continue
        cur = START_MAP.get(s.start_type, s.start_type)
        if cur == START_MAP.get(target):
            continue
        if progress_cb:
            progress_cb(f"{s.display} → {target}")
        ok, msg = set_start_type(s.name, target)
        if ok:
            backup.append({"name": s.name, "before": s.start_type})
            if target == "disabled" and s.status == "running":
                stop_service(s.name)
        changes.append({"name": s.name, "display": s.display, "from": s.start_type, "to": target, "ok": ok, "msg": msg})
    path = data_dir() / "services_backup.json"
    history = load_json(path, [])
    history.append({"fecha": now_str(), "perfil": profile, "cambios": backup})
    save_json(path, history[-30:])
    return {"changes": changes, "applied": sum(1 for c in changes if c["ok"])}


def revert_last_profile() -> tuple[int, str]:
    path = data_dir() / "services_backup.json"
    history = load_json(path, [])
    if not history:
        return 0, "No hay cambios de perfil para revertir."
    last = history.pop()
    n = 0
    for c in last["cambios"]:
        ok, _m = set_start_type(c["name"], c["before"])
        n += ok
    save_json(path, history)
    return n, f"Revertido el perfil '{PROFILES.get(last['perfil'], last['perfil'])}' del {last['fecha']}."


def delete_orphan_service(name: str) -> tuple[bool, str]:
    bfile = str(data_dir() / "backups" / f"svc_{name}_{int(time.time())}.reg")
    run_cmd(["reg", "export", f"HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\{name}", bfile, "/y"])
    run_cmd(["sc", "stop", name])
    code, out, err = run_cmd(["sc", "delete", name])
    return code == 0, f"Respaldo en {bfile}" if code == 0 else (out or err).strip()
