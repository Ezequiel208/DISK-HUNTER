# -*- coding: utf-8 -*-
"""
diagnostics.py - Motor de "Diagnóstico Completo" y "Optimizar Ahora".

Junta lo que encuentran todos los módulos, calcula una puntuación 0-100,
ordena recomendaciones por impacto y genera reportes HTML/TXT.
"""
from __future__ import annotations

import html
import os
import threading
import time
from dataclasses import dataclass, field

from config import APP_NAME, APP_VERSION, CLEAN_CATEGORIES, RISK_SAFE
from utils import (add_history, data_dir, disk_usage, fmt_date, get_logger, get_settings, human_size, is_admin,
                   known_paths, now_str)

log = get_logger()
GB = 1024 ** 3


@dataclass
class Report:
    fecha: str = field(default_factory=now_str)
    drive: str = "C:\\"
    total: int = 0
    used: int = 0
    free: int = 0
    categories: list = field(default_factory=list)       # CategoryResult
    programs: list = field(default_factory=list)          # Program
    unused: list = field(default_factory=list)            # Program sin uso
    pups: list = field(default_factory=list)
    bloat: list = field(default_factory=list)             # AppxApp
    processes: list = field(default_factory=list)         # ProcInfo innecesarios
    service_suggestions: list = field(default_factory=list)
    orphans: list = field(default_factory=list)           # Residual
    duplicates: list = field(default_factory=list)
    security: list = field(default_factory=list)          # Finding
    startup: list = field(default_factory=list)
    hiberfil: int = 0
    pagefile: dict = field(default_factory=dict)
    quarantine: int = 0
    score: int = 0
    recommendations: list = field(default_factory=list)
    errors: list = field(default_factory=list)
    duration: float = 0.0

    # Totales recuperables
    @property
    def safe_cleanable(self) -> int:
        return sum(c.size for c in self.categories if c.cat["risk"] == RISK_SAFE and c.cat.get("default") and c.available)

    @property
    def all_cleanable(self) -> int:
        return sum(c.size for c in self.categories if c.available)

    @property
    def unused_size(self) -> int:
        return sum(p.size for p in self.unused)

    @property
    def bloat_size(self) -> int:
        return sum(a.size + a.data_size for a in self.bloat if a.risk == RISK_SAFE)

    @property
    def orphan_size(self) -> int:
        return sum(o.size for o in self.orphans)

    @property
    def dup_size(self) -> int:
        return sum(g["wasted"] for g in self.duplicates)

    @property
    def proc_ram(self) -> int:
        return sum(p.ram for p in self.processes)

    @property
    def recoverable(self) -> int:
        return self.all_cleanable + self.unused_size + self.bloat_size + self.orphan_size + self.dup_size


def run_full_diagnosis(progress_cb=None, cancel: threading.Event | None = None, drive: str | None = None,
                       include_duplicates: bool = True) -> Report:
    import cleaner
    import programs as pg
    t0 = time.time()
    s = get_settings()
    cancel = cancel or threading.Event()
    rep = Report(drive=drive or known_paths()["SYSTEMDRIVE"])
    rep.total, rep.used, rep.free = disk_usage(rep.drive)
    steps = 9 if include_duplicates else 8
    step = [0]

    def stage(name):
        step[0] += 1
        if progress_cb:
            progress_cb(f"[{step[0]}/{steps}] {name}", (step[0] - 1) / steps)

    def sub(text, frac=None):
        if progress_cb:
            progress_cb(text, (step[0] - 1 + (frac or 0)) / steps)

    def guard(fn, label):
        if cancel.is_set():
            return
        try:
            fn()
        except Exception as e:  # noqa: BLE001
            log.exception("Diagnóstico: %s", label)
            rep.errors.append(f"{label}: {e}")

    # 1. Archivos limpiables
    def _clean():
        stage("Archivos limpiables")
        for i, cat in enumerate(CLEAN_CATEGORIES):
            if cancel.is_set():
                return
            if cat["id"] in ("component_resetbase",):
                continue
            sub(f"Analizando: {cat['name']}", i / len(CLEAN_CATEGORIES))
            rep.categories.append(cleaner.analyze_category(cat, s, cancel))
        rep.hiberfil = cleaner.hiberfil_size()
        rep.pagefile = cleaner.pagefile_info()
        rep.quarantine = cleaner.Quarantine().total_size()
    guard(_clean, "Limpieza")

    # 2. Programas sin uso
    def _progs():
        stage("Programas instalados y uso")
        rep.programs = pg.get_installed_programs()
        pg.enrich_usage(rep.programs, True, lambda t, f: sub(t, f), cancel)
        limit = time.time() - s["unused_days"] * 86400
        for p in rep.programs:
            ref = p.last_used or p.install_date
            if ref and ref < limit and p.size > 0:
                rep.unused.append(p)
            if p.pup:
                rep.pups.append(p)
        rep.unused.sort(key=lambda p: p.size, reverse=True)
    guard(_progs, "Programas")

    # 3. Bloatware
    def _bloat():
        stage("Bloatware")
        import bloatware
        rep.bloat = bloatware.list_bloatware(lambda t, f: sub(t, f))
    guard(_bloat, "Bloatware")

    # 4. Procesos
    def _procs():
        stage("Procesos")
        import processes
        mon = processes.ProcessMonitor()
        mon.snapshot()
        time.sleep(1.5)
        snap = mon.snapshot()
        rep.processes = [p for p in snap if p.kind == "Segundo plano" and not p.critical
                         and p.ram > 30 * 1024 * 1024 and p.user and p.name.lower() not in ("diskhunter.exe", "python.exe", "pythonw.exe")]
        rep.processes.sort(key=lambda p: p.ram, reverse=True)
        rep.startup = [e for e in processes.list_startup() if e.enabled]
    guard(_procs, "Procesos")

    # 5. Servicios
    def _svcs():
        stage("Servicios")
        import services
        rep.service_suggestions = services.suggestions(services.list_services())
    guard(_svcs, "Servicios")

    # 6. Residuos de desinstalaciones
    def _orph():
        stage("Residuos de programas desinstalados")
        rep.orphans = pg.find_orphan_folders(rep.programs or pg.get_installed_programs(),
                                             lambda t: sub(t), cancel)
    guard(_orph, "Huérfanos")

    # 7. Duplicados (carpetas de usuario)
    if include_duplicates:
        def _dups():
            stage("Archivos duplicados")
            from scanner import find_duplicates
            up = known_paths()["USERPROFILE"]
            roots = [os.path.join(up, d) for d in ("Documents", "Downloads", "Desktop", "Pictures", "Videos", "Music",
                                                   "OneDrive")]
            rep.duplicates = find_duplicates(roots, max(1, s["duplicate_min_mb"]) * 1024 * 1024,
                                             lambda t, f: sub(t, f), cancel)
        guard(_dups, "Duplicados")

    # 8. Seguridad
    def _sec():
        stage("Seguridad")
        import security
        rep.security = security.scan_processes() + security.scan_risky_files(lambda t: sub(t), cancel)
    guard(_sec, "Seguridad")

    stage("Calculando puntuación")
    rep.score = compute_score(rep)
    rep.recommendations = build_recommendations(rep)
    rep.duration = time.time() - t0
    if progress_cb:
        progress_cb("Diagnóstico terminado", 1.0)
    add_history("Diagnóstico", f"Puntuación {rep.score}/100 · recuperable {human_size(rep.recoverable)}", 0,
                {"score": rep.score, "recuperable": rep.recoverable})
    return rep


def compute_score(rep: Report) -> int:
    score = 100.0
    if rep.total:
        pct = rep.free / rep.total
        score -= 25 if pct < 0.10 else 15 if pct < 0.15 else 8 if pct < 0.20 else 0
    score -= min(20, rep.safe_cleanable / GB * 2)
    score -= min(10, len(rep.unused))
    score -= min(10, sum(1 for a in rep.bloat if a.risk == RISK_SAFE) * 0.5)
    score -= min(8, sum(1 for x in rep.service_suggestions if x["action"] in ("disabled", "eliminar")))
    score -= min(10, rep.orphan_size / GB * 2)
    score -= min(7, rep.dup_size / GB)
    high = sum(1 for f in rep.security if f.severity == "alta")
    med = sum(1 for f in rep.security if f.severity == "media")
    score -= min(20, high * 10 + med * 3)
    score -= min(8, max(0, len(rep.startup) - 10))
    score -= min(5, len(rep.pups) * 2)
    return int(max(0, min(100, round(score))))


def build_recommendations(rep: Report) -> list[dict]:
    rec = []

    def add(title, size, risk, module, detail="", ram=0):
        rec.append({"title": title, "size": size, "ram": ram, "risk": risk, "module": module, "detail": detail})

    safe = [c for c in rep.categories if c.size and c.cat["risk"] == RISK_SAFE and c.available]
    if safe:
        add("Limpiar temporales, cachés y logs", sum(c.size for c in safe), "seguro", "Limpieza",
            ", ".join(f"{c.cat['name']} ({human_size(c.size)})" for c in sorted(safe, key=lambda c: -c.size)[:4]))
    for c in rep.categories:
        if c.size and c.cat["risk"] != RISK_SAFE and c.available:
            add(c.cat["name"], c.size, c.cat["risk"], "Limpieza", c.cat["desc"])
    if rep.unused:
        add(f"{len(rep.unused)} programas sin uso en los últimos {get_settings()['unused_days']} días",
            rep.unused_size, "revisar", "Programas",
            ", ".join(f"{p.name} ({human_size(p.size)})" for p in rep.unused[:5]))
    if rep.orphans:
        add(f"{len(rep.orphans)} carpetas de programas ya desinstalados", rep.orphan_size, "revisar", "Programas",
            ", ".join(f"{os.path.basename(o.path)} ({human_size(o.size)})" for o in rep.orphans[:5]))
    if rep.duplicates:
        add(f"{len(rep.duplicates)} grupos de archivos duplicados", rep.dup_size, "revisar", "Análisis",
            "Comparados por SHA-256")
    sb = [a for a in rep.bloat if a.risk == RISK_SAFE]
    if sb:
        add(f"{len(sb)} apps preinstaladas seguras de quitar", rep.bloat_size, "seguro", "Bloatware",
            ", ".join(a.display for a in sb[:6]))
    if rep.pups:
        add(f"{len(rep.pups)} programas potencialmente no deseados (PUP)", sum(p.size for p in rep.pups), "revisar",
            "Programas", ", ".join(p.name for p in rep.pups[:5]))
    if rep.service_suggestions:
        add(f"{len(rep.service_suggestions)} servicios optimizables", 0, "revisar", "Servicios",
            "; ".join(x["service"].display for x in rep.service_suggestions[:5]),
            ram=sum(x["ram"] for x in rep.service_suggestions))
    if rep.processes:
        add(f"{len(rep.processes)} procesos en segundo plano pesados", 0, "revisar", "Procesos",
            ", ".join(f"{p.name} ({human_size(p.ram)})" for p in rep.processes[:5]), ram=rep.proc_ram)
    if len(rep.startup) > 8:
        add(f"{len(rep.startup)} programas arrancan con Windows", 0, "revisar", "Procesos",
            "Deshabilitar los que no necesitás acelera el inicio.")
    if rep.quarantine:
        add("Vaciar la cuarentena", rep.quarantine, "seguro", "Cuarentena",
            "Archivos de limpiezas anteriores que todavía ocupan espacio.")
    if rep.pagefile.get("tip"):
        add("Archivo de paginación sobredimensionado", 0, "avanzado", "Limpieza", rep.pagefile["tip"])
    sec_high = [f for f in rep.security if f.severity in ("alta", "media")]
    if sec_high:
        add(f"{len(sec_high)} hallazgos de seguridad para revisar", 0, "avanzado", "Seguridad",
            "; ".join(os.path.basename(f.path) + ": " + f.reason for f in sec_high[:3]))
    # Ordena por impacto: espacio primero, después RAM, seguridad arriba si hay altos
    rec.sort(key=lambda r: (0 if "seguridad" in r["title"] and any(f.severity == "alta" for f in rep.security) else 1,
                            -(r["size"] + r["ram"] * 4)))
    return rec


# --------------------------------------------------------------------------
# Optimización automática
# --------------------------------------------------------------------------
def auto_optimize(rep: Report | None, progress_cb=None, cancel: threading.Event | None = None) -> dict:
    """
    Ejecuta SOLO acciones seguras: categorías verdes marcadas por defecto,
    vaciar cuarentena vieja y DNS. Todo lo demás queda como sugerencia.
    """
    import cleaner
    s = get_settings()
    result = {"restore_point": None, "freed": 0, "messages": [], "summary": []}
    before = disk_usage(known_paths()["SYSTEMDRIVE"])[2]
    if s.get("create_restore_point") and is_admin():
        if progress_cb:
            progress_cb("Creando punto de restauración...", 0.02)
        ok, msg = cleaner.create_restore_point("Disk Hunter - Optimización automática")
        result["restore_point"] = ok
        result["messages"].append(msg)
    cats = rep.categories if rep and rep.categories else [cleaner.analyze_category(c, s) for c in CLEAN_CATEGORIES
                                                          if c["risk"] == RISK_SAFE and c.get("default")]
    todo = [c for c in cats if c.cat["risk"] == RISK_SAFE and c.cat.get("default") and c.available
            and (c.size or c.cat["id"] == "dns_cache")]
    for c in todo:
        for it in c.items:
            it.selected = True
    out = cleaner.run_cleanup(todo, s, progress_cb, cancel, "Optimización automática")
    result["summary"] = out["summary"]
    result["messages"].extend(out["messages"])
    q = cleaner.Quarantine()
    purged = q.purge(older_than_days=s.get("quarantine_days", 7))
    if purged:
        result["messages"].append(f"Cuarentena antigua vaciada: {human_size(purged)}")
    after = disk_usage(known_paths()["SYSTEMDRIVE"])[2]
    result["freed"] = max(0, after - before)
    pending = []
    if rep:
        pending = [r for r in rep.recommendations if r["risk"] != "seguro" or r["module"] in ("Bloatware",)]
    result["pending"] = pending
    try:
        import psutil
        result["ram_free"] = psutil.virtual_memory().available
    except Exception:
        result["ram_free"] = 0
    return result


# --------------------------------------------------------------------------
# Reportes
# --------------------------------------------------------------------------
def _e(s) -> str:
    return html.escape(str(s or ""))


def generate_html_report(rep: Report, path: str | None = None) -> str:
    path = path or str(data_dir() / "reports" / f"diagnostico_{time.strftime('%Y%m%d_%H%M%S')}.html")
    color = "#3fb950" if rep.score >= 75 else "#d29922" if rep.score >= 50 else "#f85149"
    rows = []

    def table(title, headers, data):
        if not data:
            return
        rows.append(f"<h2>{_e(title)}</h2><table><tr>" + "".join(f"<th>{_e(h)}</th>" for h in headers) + "</tr>")
        for r in data:
            rows.append("<tr>" + "".join(f"<td>{_e(c)}</td>" for c in r) + "</tr>")
        rows.append("</table>")

    table("Recomendaciones (por impacto)", ["Acción", "Espacio", "RAM", "Riesgo", "Módulo", "Detalle"],
          [(r["title"], human_size(r["size"]) if r["size"] else "—", human_size(r["ram"]) if r["ram"] else "—",
            r["risk"], r["module"], r["detail"]) for r in rep.recommendations])
    table("Archivos limpiables", ["Categoría", "Tamaño", "Elementos", "Riesgo", "Nota"],
          [(c.cat["name"], human_size(c.size), c.count, c.cat["risk"], c.note)
           for c in sorted(rep.categories, key=lambda c: -c.size) if c.size or c.note])
    table("Programas sin uso", ["Programa", "Tamaño", "Último uso", "Fuente", "Instalado"],
          [(p.name, human_size(p.size), fmt_date(p.last_used), p.last_used_source or "nunca detectado",
            fmt_date(p.install_date)) for p in rep.unused])
    table("Carpetas huérfanas", ["Carpeta", "Tamaño", "Detalle", "Confianza"],
          [(o.path, human_size(o.size), o.detail, o.confidence) for o in rep.orphans])
    table("Bloatware", ["App", "Tamaño", "Riesgo", "Categoría"],
          [(a.display, human_size(a.size + a.data_size), a.risk, a.category) for a in rep.bloat])
    table("Duplicados (top 50)", ["Archivo", "Copias", "Desperdicio"],
          [(g["files"][0][0], len(g["files"]), human_size(g["wasted"])) for g in rep.duplicates[:50]])
    table("Servicios optimizables", ["Servicio", "Sugerencia"],
          [(x["service"].display, x["text"]) for x in rep.service_suggestions])
    table("Procesos en segundo plano", ["Proceso", "RAM", "Ruta"],
          [(p.name, human_size(p.ram), p.exe) for p in rep.processes])
    table("Seguridad", ["Tipo", "Ruta", "Motivo", "Severidad", "Extra"],
          [(f.kind, f.path, f.reason, f.severity, f.extra) for f in rep.security])
    if rep.errors:
        table("Errores durante el análisis", ["Detalle"], [(e,) for e in rep.errors])
    doc = f"""<!DOCTYPE html><html lang="es"><head><meta charset="utf-8"><title>{APP_NAME} - Diagnóstico {rep.fecha}</title>
<style>body{{font-family:Segoe UI,Arial,sans-serif;background:#0d1117;color:#e6edf3;margin:32px}}
h1{{margin:0}}h2{{margin-top:32px;border-bottom:1px solid #30363d;padding-bottom:6px}}
table{{border-collapse:collapse;width:100%;font-size:13px}}th,td{{border:1px solid #30363d;padding:6px 8px;text-align:left;vertical-align:top}}
th{{background:#161b22}}tr:nth-child(even){{background:#11161d}}.kpi{{display:inline-block;margin:16px 24px 0 0}}
.kpi b{{display:block;font-size:26px}}.score{{color:{color}}}</style></head><body>
<h1>{APP_NAME} · Reporte de diagnóstico</h1><div>{_e(rep.fecha)} · unidad {_e(rep.drive)} · {rep.duration:.0f} s · v{APP_VERSION}</div>
<div class="kpi">Puntuación<b class="score">{rep.score}/100</b></div>
<div class="kpi">Espacio libre<b>{human_size(rep.free)} de {human_size(rep.total)}</b></div>
<div class="kpi">Recuperable estimado<b>{human_size(rep.recoverable)}</b></div>
<div class="kpi">Limpieza segura<b>{human_size(rep.safe_cleanable)}</b></div>
<div class="kpi">hiberfil.sys<b>{human_size(rep.hiberfil)}</b></div>
<div class="kpi">pagefile.sys<b>{human_size(rep.pagefile.get('size', 0))}</b></div>
{''.join(rows)}</body></html>"""
    with open(path, "w", encoding="utf-8") as f:
        f.write(doc)
    return path


def generate_text_report(title: str, lines: list[str], path: str | None = None) -> str:
    path = path or str(data_dir() / "reports" / f"{title.lower().replace(' ', '_')}_{time.strftime('%Y%m%d_%H%M%S')}.txt")
    with open(path, "w", encoding="utf-8") as f:
        f.write(f"{APP_NAME} v{APP_VERSION} - {title}\n{now_str()}\n{'=' * 60}\n")
        f.write("\n".join(lines))
    return path
