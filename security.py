# -*- coding: utf-8 -*-
"""
security.py - Análisis de seguridad básico (complemento, NO reemplaza a un
antivirus): ejecutables en ubicaciones de riesgo, hashes contra una base
local, procesos sospechosos, extensiones de navegador y escaneo puntual con
Microsoft Defender.
"""
from __future__ import annotations

import json
import os
import re
import threading
import time
from dataclasses import dataclass

from config import CHROMIUM_BROWSERS, RISKY_EXTENSIONS, load_malware_hashes
from scanner import CLOUD_ONLY_ATTRS, sha256_file
from utils import data_dir, expand, get_logger, known_paths, load_json, ps_quote, run_cmd, run_ps_json, save_json

log = get_logger()

SEV_HIGH, SEV_MED, SEV_LOW = "alta", "media", "baja"


@dataclass
class Finding:
    kind: str          # archivo | proceso | extensión | inicio
    path: str
    reason: str
    severity: str = SEV_LOW
    size: int = 0
    sha256: str = ""
    extra: str = ""


def _risk_locations() -> list[tuple[str, int]]:
    """(carpeta, profundidad máxima)"""
    kp = known_paths()
    return [
        (kp["TEMP"], 3),
        (os.path.join(kp["WINDIR"], "Temp"), 2),
        (kp["APPDATA"], 1),                 # exe sueltos en Roaming o una carpeta abajo
        (kp["LOCALAPPDATA"], 0),            # exe directo en Local (muy raro en software legítimo)
        (kp["LOCALLOW"], 1),
        (kp["PUBLIC"], 2),
        (kp["PROGRAMDATA"], 0),
        (kp["DOWNLOADS"], 0),
        (os.path.join(kp["APPDATA"], r"Microsoft\Windows\Start Menu\Programs\Startup"), 0),
        (os.path.join(kp["PROGRAMDATA"], r"Microsoft\Windows\Start Menu\Programs\StartUp"), 0),
        (os.path.join(kp["WINDIR"], "Tasks"), 1),
        (kp["USERPROFILE"], 0),
    ]


def scan_risky_files(progress_cb=None, cancel: threading.Event | None = None,
                     max_hash_size: int = 150 * 1024 * 1024) -> list[Finding]:
    db = load_malware_hashes()
    found: list[Finding] = []
    to_check_sig: list[str] = []
    seen = set()
    for base, depth in _risk_locations():
        if not base or not os.path.isdir(base):
            continue
        base_depth = base.rstrip("\\").count("\\")
        for root, dirs, files in os.walk(base):
            if cancel and cancel.is_set():
                return found
            d = root.count("\\") - base_depth
            if d >= depth:
                dirs[:] = []
            dirs[:] = [x for x in dirs if x.lower() not in ("microsoft", "packages", "google", "mozilla")]
            for f in files:
                ext = os.path.splitext(f)[1].lower()
                if ext not in RISKY_EXTENSIONS or ext == ".lnk" and "startup" not in root.lower():
                    continue
                p = os.path.join(root, f)
                if os.path.normcase(p) in seen:
                    continue
                seen.add(os.path.normcase(p))
                if progress_cb and len(seen) % 20 == 0:
                    progress_cb(f"Revisando {p}")
                try:
                    st = os.stat(p)
                    size = st.st_size
                except OSError:
                    continue
                cloud = getattr(st, "st_file_attributes", 0) & CLOUD_ONLY_ATTRS
                h = sha256_file(p, cancel) if size <= max_hash_size and not cloud else ""
                if h and h in db:
                    found.append(Finding("archivo", p, f"Coincide con firma conocida: {db[h]}", SEV_HIGH, size, h))
                    continue
                reasons = []
                low = f.lower()
                if re.search(r"\.(pdf|doc|docx|xls|jpg|png|txt|mp3|mp4|zip)\.(exe|scr|com|bat|js|vbs)$", low):
                    reasons.append("Doble extensión (truco para parecer documento)")
                if ext in (".scr", ".pif", ".com", ".hta", ".vbe", ".jse"):
                    reasons.append(f"Tipo de archivo raro y riesgoso ({ext})")
                in_startup = "startup" in root.lower()
                if in_startup and ext not in (".lnk", ".ini"):
                    reasons.append("Script/ejecutable directo en la carpeta Inicio")
                if ext in (".exe", ".dll", ".scr") and ("\\temp" in root.lower() or root.rstrip("\\").lower() in (
                        known_paths()["APPDATA"].lower(), known_paths()["LOCALAPPDATA"].lower(),
                        known_paths()["PROGRAMDATA"].lower(), known_paths()["PUBLIC"].lower())):
                    to_check_sig.append(p)
                    reasons.append("Ejecutable en ubicación típica de malware")
                if ext in (".vbs", ".js", ".ps1", ".bat", ".cmd", ".wsf") and "\\temp" not in root.lower() and d <= 1:
                    reasons.append("Script suelto en carpeta de usuario/sistema")
                if reasons:
                    sev = SEV_MED if len(reasons) > 1 or in_startup else SEV_LOW
                    found.append(Finding("archivo", p, "; ".join(reasons), sev, size, h or ""))
    # Firma digital de los ejecutables marcados: firmados válidos bajan a 'baja'
    if to_check_sig:
        sigs = check_signatures(to_check_sig[:150])
        for fnd in found:
            s = sigs.get(os.path.normcase(fnd.path))
            if s:
                status, signer = s
                fnd.extra = f"Firma: {status} {signer}".strip()
                if status == "Valid":
                    fnd.severity = SEV_LOW
                elif status in ("NotSigned", "HashMismatch") and fnd.severity == SEV_LOW:
                    fnd.severity = SEV_MED
    order = {SEV_HIGH: 0, SEV_MED: 1, SEV_LOW: 2}
    found.sort(key=lambda x: order[x.severity])
    return found


def check_signatures(paths: list[str]) -> dict[str, tuple[str, str]]:
    out = {}
    for i in range(0, len(paths), 50):
        chunk = paths[i:i + 50]
        arr = ",".join(ps_quote(p) for p in chunk)
        rows = run_ps_json(
            f"@({arr}) | ForEach-Object {{ $s=Get-AuthenticodeSignature -LiteralPath $_ -ErrorAction SilentlyContinue; "
            "[pscustomobject]@{P=$_; S=[string]$s.Status; N=if($s.SignerCertificate){$s.SignerCertificate.GetNameInfo('SimpleName',$false)}else{''}} }",
            timeout=180)
        for r in rows:
            out[os.path.normcase(r.get("P") or "")] = (r.get("S") or "", r.get("N") or "")
    return out


def scan_processes() -> list[Finding]:
    from processes import ProcessMonitor
    mon = ProcessMonitor()
    out = []
    for p in mon.snapshot():
        if p.flags:
            sev = SEV_HIGH if any("borrado" in f or "Nombre de proceso de sistema" in f or "fuera de su carpeta" in f
                                  for f in p.flags) else SEV_MED
            out.append(Finding("proceso", p.exe or p.name, "; ".join(p.flags), sev,
                               extra=f"PID {p.pid} · padre: {p.parent}"))
    return out


# --------------------------------------------------------------------------
# Extensiones de navegador
# --------------------------------------------------------------------------
@dataclass
class Extension:
    browser: str
    profile: str
    ext_id: str
    name: str
    version: str
    installed: float | None
    from_store: bool | None
    enabled: bool
    permissions: list
    path: str
    flags: list


DANGEROUS_PERMS = {"<all_urls>", "webRequest", "webRequestBlocking", "proxy", "debugger", "nativeMessaging",
                   "management", "cookies", "history", "tabs", "clipboardRead", "downloads", "declarativeNetRequest",
                   "scripting", "privacy"}


def _resolve_msg(name: str, ext_dir: str, default_locale: str | None) -> str:
    m = re.match(r"__MSG_(.+)__", name or "")
    if not m:
        return name
    key = m.group(1).lower()
    for loc in filter(None, [default_locale, "es", "es_419", "en", "en_US"]):
        f = os.path.join(ext_dir, "_locales", loc, "messages.json")
        try:
            with open(f, encoding="utf-8-sig") as fh:
                msgs = {k.lower(): v for k, v in json.load(fh).items()}
            if key in msgs:
                return msgs[key].get("message", name)
        except (OSError, ValueError):
            continue
    return name


def list_browser_extensions() -> list[Extension]:
    out: list[Extension] = []
    now = time.time()
    for bname, ud in CHROMIUM_BROWSERS:
        ud = expand(ud)
        if not os.path.isdir(ud):
            continue
        profiles = [ud] if bname.startswith("Opera") else [os.path.join(ud, d) for d in os.listdir(ud)
                                                          if d == "Default" or d.startswith("Profile ")]
        for prof in profiles:
            settings = {}
            for pf in ("Secure Preferences", "Preferences"):
                try:
                    with open(os.path.join(prof, pf), encoding="utf-8") as fh:
                        settings.update(json.load(fh).get("extensions", {}).get("settings", {}))
                except (OSError, ValueError):
                    pass
            ext_root = os.path.join(prof, "Extensions")
            if not os.path.isdir(ext_root):
                continue
            for eid in os.listdir(ext_root):
                edir = os.path.join(ext_root, eid)
                try:
                    versions = sorted(os.listdir(edir))
                except OSError:
                    continue
                if not versions:
                    continue
                vdir = os.path.join(edir, versions[-1])
                try:
                    with open(os.path.join(vdir, "manifest.json"), encoding="utf-8-sig") as fh:
                        man = json.load(fh)
                except (OSError, ValueError):
                    continue
                st = settings.get(eid, {})
                inst = None
                it = st.get("install_time") or st.get("first_install_time")
                if it and str(it).isdigit():
                    inst = int(it) / 1_000_000 - 11644473600  # microsegundos desde 1601
                if not inst:
                    try:
                        inst = os.path.getmtime(edir)
                    except OSError:
                        inst = None
                from_store = st.get("from_webstore")
                if st.get("location") in (5, 10):  # componentes internos / externos de política
                    continue
                perms = list(man.get("permissions", [])) + list(man.get("host_permissions", []))
                perms = [p for p in perms if isinstance(p, str)]
                name = _resolve_msg(man.get("name", eid), vdir, man.get("default_locale"))
                flags = []
                if inst and now - inst < 14 * 86400:
                    flags.append("Instalada hace menos de 14 días")
                if from_store is False:
                    flags.append("No proviene de la tienda oficial")
                risky = sorted(set(perms) & DANGEROUS_PERMS) + [p for p in perms if p in ("<all_urls>", "*://*/*", "http://*/*", "https://*/*")]
                if risky:
                    flags.append("Permisos amplios: " + ", ".join(sorted(set(risky))[:5]))
                state = st.get("state")
                disabled = st.get("disable_reasons")
                enabled = state != 0 and not disabled
                out.append(Extension(bname, os.path.basename(prof), eid, name, man.get("version", ""), inst,
                                     from_store, enabled, perms, vdir, flags))
    # Firefox
    for base in (expand(r"{APPDATA}\Mozilla\Firefox\Profiles"),):
        if not os.path.isdir(base):
            continue
        for prof in os.listdir(base):
            try:
                with open(os.path.join(base, prof, "extensions.json"), encoding="utf-8") as fh:
                    data = json.load(fh)
            except (OSError, ValueError):
                continue
            for a in data.get("addons", []):
                if a.get("location") not in ("app-profile", "app-system-user"):
                    continue
                inst = (a.get("installDate") or 0) / 1000 or None
                flags = []
                if inst and now - inst < 14 * 86400:
                    flags.append("Instalada hace menos de 14 días")
                if (a.get("signedState") or 0) < 2:
                    flags.append("Sin firma de Mozilla")
                name = (a.get("defaultLocale") or {}).get("name") or a.get("id")
                out.append(Extension("Firefox", prof.split(".")[-1], a.get("id", ""), name, a.get("version", ""),
                                     inst, None, bool(a.get("active")), a.get("userPermissions", {}).get("permissions", []) if a.get("userPermissions") else [],
                                     a.get("path", ""), flags))
    out.sort(key=lambda e: (-(len(e.flags)), -(e.installed or 0)))
    return out


# --------------------------------------------------------------------------
# Microsoft Defender
# --------------------------------------------------------------------------
def _mpcmdrun() -> str:
    cands = [os.path.join(expand("{PROGRAMFILES}"), "Windows Defender", "MpCmdRun.exe")]
    plat = os.path.join(expand("{PROGRAMDATA}"), r"Microsoft\Windows Defender\Platform")
    if os.path.isdir(plat):
        for v in sorted(os.listdir(plat), reverse=True):
            cands.insert(0, os.path.join(plat, v, "MpCmdRun.exe"))
    return next((c for c in cands if os.path.isfile(c)), "")


def defender_scan_file(path: str) -> tuple[str, str]:
    """Escanea un archivo/carpeta con Defender sin remediar. Devuelve (estado, salida)."""
    exe = _mpcmdrun()
    if not exe:
        return "no_disponible", "Microsoft Defender no está disponible (¿otro antivirus activo?)."
    code, out, err = run_cmd([exe, "-Scan", "-ScanType", "3", "-File", path, "-DisableRemediation"], timeout=1800)
    if code == 0:
        return "limpio", "Defender no encontró amenazas."
    if code == 2:
        return "amenaza", (out or err).strip()[-800:]
    return "error", (out or err).strip()[-400:] or f"Código {code}"


def defender_quick_scan() -> tuple[str, str]:
    exe = _mpcmdrun()
    if not exe:
        return "no_disponible", "Microsoft Defender no está disponible."
    code, out, err = run_cmd([exe, "-Scan", "-ScanType", "1"], timeout=3600)
    return ("limpio" if code == 0 else "amenaza" if code == 2 else "error"), (out or err).strip()[-800:]


def import_hashes(file_path: str) -> int:
    """Importa SHA-256 desde un .txt/.csv (uno por línea o en cualquier columna)."""
    extra_path = data_dir() / "malware_hashes_extra.json"
    extra = load_json(extra_path, {"sha256": {}})
    n = 0
    name = os.path.basename(file_path)
    with open(file_path, encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            if line.startswith("#"):
                continue
            for h in re.findall(r"\b[a-fA-F0-9]{64}\b", line):
                hl = h.lower()
                if hl not in extra["sha256"]:
                    extra["sha256"][hl] = f"Importado de {name}"
                    n += 1
    save_json(extra_path, extra)
    return n
