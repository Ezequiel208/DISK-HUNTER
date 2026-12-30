# -*- coding: utf-8 -*-
"""
gui.py - Interfaz gráfica de Disk Hunter (CustomTkinter + ttk.Treeview).

Arquitectura:
  * App: ventana principal, barra lateral, barra de estado y el ejecutor de
    tareas en segundo plano (run_task). Los hilos NUNCA tocan widgets: mandan
    mensajes a una cola que la ventana procesa cada 100 ms.
  * DataTree: tabla con columnas ordenables y casillas de selección.
  * Una clase Page por módulo (Dashboard, Análisis, Limpieza, Programas,
    Bloatware, Procesos, Servicios, Seguridad, Historial, Ajustes).
"""
from __future__ import annotations

import os
import queue
import threading
import time
import traceback
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

import customtkinter as ctk

import cleaner
from config import APP_NAME, APP_VERSION, CLEAN_CATEGORIES, FILE_TYPES, RISK_COLORS, RISK_LABELS
from utils import (add_history, data_dir, disk_usage, fmt_date, get_history, get_logger, get_settings, human_size,
                   is_admin, known_paths, list_fixed_drives, open_in_explorer, relaunch_as_admin, save_settings)

log = get_logger()

# --------------------------------------------------------------------------
# Paleta (tema oscuro técnico)
# --------------------------------------------------------------------------
BG = "#0d1117"
PANEL = "#161b22"
PANEL2 = "#1c2230"
BORDER = "#30363d"
TEXT = "#e6edf3"
MUTED = "#8b949e"
ACCENT = "#2f81f7"
GREEN, YELLOW, RED = RISK_COLORS["seguro"], RISK_COLORS["revisar"], RISK_COLORS["avanzado"]
FONT = "Segoe UI"
MONO = "Consolas"
CHECK_ON, CHECK_OFF = "☑", "☐"

TYPE_COLORS = {"Video": "#a371f7", "Imágenes": "#3fb950", "Audio": "#db61a2", "Comprimidos": "#d29922",
               "Instaladores / ISO": "#f0883e", "Documentos": "#58a6ff", "Juegos / datos": "#56d364",
               "Máquinas virtuales": "#bc8cff", "Logs / dumps": "#f85149", "Bases de datos": "#79c0ff",
               "Temporales": "#ff7b72", "Otros": "#6e7681"}
_EXT_TYPE = {e: t for t, es in FILE_TYPES.items() for e in es}


def risk_tag(risk: str) -> str:
    return {"seguro": "green", "revisar": "yellow", "avanzado": "red"}.get(risk, "")


# ==========================================================================
# Widgets comunes
# ==========================================================================
class DataTree(ttk.Frame):
    """Treeview con scroll, orden por columna y (opcional) casillas."""

    def __init__(self, master, columns, check=False, height=14, on_select=None, on_double=None, tree_mode=False):
        super().__init__(master, style="Dark.TFrame")
        self.check = check
        self.columns = [c[0] for c in columns]
        cols = (["_chk"] if check else []) + self.columns
        self.tree = ttk.Treeview(self, columns=cols, show="tree headings" if tree_mode else "headings",
                                 height=height, style="Dark.Treeview", selectmode="extended")
        if tree_mode:
            self.tree.column("#0", width=280, stretch=True)
        if check:
            self.tree.heading("_chk", text=CHECK_OFF, command=self.toggle_all)
            self.tree.column("_chk", width=34, minwidth=34, stretch=False, anchor="center")
        for cid, head, width, anchor in columns:
            self.tree.heading(cid, text=head, command=lambda c=cid: self.sort_by(c))
            self.tree.column(cid, width=width, minwidth=40, anchor=anchor, stretch=cid == columns[-1][0] or width > 250)
        vsb = ttk.Scrollbar(self, orient="vertical", command=self.tree.yview, style="Dark.Vertical.TScrollbar")
        hsb = ttk.Scrollbar(self, orient="horizontal", command=self.tree.xview, style="Dark.Horizontal.TScrollbar")
        self.tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        hsb.grid(row=1, column=0, sticky="ew")
        self.rowconfigure(0, weight=1)
        self.columnconfigure(0, weight=1)
        for tag, color in (("green", GREEN), ("yellow", YELLOW), ("red", RED), ("muted", MUTED), ("accent", ACCENT)):
            self.tree.tag_configure(tag, foreground=color)
        self.objs: dict[str, object] = {}
        self.sortvals: dict[str, dict] = {}
        self.checked: set[str] = set()
        self._sort = (None, False)
        self._all = False
        self.on_check = None
        self.tree.bind("<Button-1>", self._click, add="+")
        if on_select:
            self.tree.bind("<<TreeviewSelect>>", lambda e: on_select(self.selected_objs()))
        if on_double:
            self.tree.bind("<Double-1>", lambda e: on_double(self.selected_objs()))

    # --- datos
    def clear(self):
        self.tree.delete(*self.tree.get_children())
        self.objs.clear()
        self.sortvals.clear()
        self.checked.clear()

    def add(self, values, obj=None, sort=None, tags=(), checked=False, parent="", iid=None, text="", open_=False):
        vals = ([CHECK_ON if checked else CHECK_OFF] if self.check else []) + list(values)
        iid = self.tree.insert(parent, "end", iid=iid, values=vals, tags=tags, text=text, open=open_)
        self.objs[iid] = obj
        if sort:
            self.sortvals[iid] = sort
        if checked:
            self.checked.add(iid)
        return iid

    def update_row(self, iid, values, sort=None, tags=None):
        vals = ([CHECK_ON if iid in self.checked else CHECK_OFF] if self.check else []) + list(values)
        self.tree.item(iid, values=vals)
        if tags is not None:
            self.tree.item(iid, tags=tags)
        if sort:
            self.sortvals[iid] = sort

    def selected_objs(self):
        return [self.objs.get(i) for i in self.tree.selection() if self.objs.get(i) is not None]

    def checked_objs(self):
        return [self.objs[i] for i in self.tree.get_children() if i in self.checked and self.objs.get(i) is not None] + \
               [self.objs[i] for i in self.checked if self.tree.parent(i) and self.objs.get(i) is not None]

    def set_checked(self, iid, value: bool):
        if not self.check or not self.tree.exists(iid):
            return
        if value:
            self.checked.add(iid)
        else:
            self.checked.discard(iid)
        self.tree.set(iid, "_chk", CHECK_ON if value else CHECK_OFF)
        if self.on_check:
            self.on_check()

    def check_where(self, pred):
        for iid, obj in self.objs.items():
            if obj is not None:
                self.set_checked(iid, bool(pred(obj)))

    def toggle_all(self):
        self._all = not self._all
        for iid in self.tree.get_children():
            self.set_checked(iid, self._all)
        self.tree.heading("_chk", text=CHECK_ON if self._all else CHECK_OFF)

    def _click(self, e):
        if not self.check:
            return
        if self.tree.identify_region(e.x, e.y) != "cell":
            return
        col = self.tree.identify_column(e.x)
        if col == "#1":
            iid = self.tree.identify_row(e.y)
            if iid:
                self.set_checked(iid, iid not in self.checked)
                return "break"

    def sort_by(self, col):
        cur, rev = self._sort
        rev = not rev if cur == col else col not in ("name", "nombre")
        self._sort = (col, rev)
        self._apply_sort()

    def _apply_sort(self):
        col, rev = self._sort
        if not col:
            return
        items = list(self.tree.get_children(""))

        def key(i):
            sv = self.sortvals.get(i, {})
            if col in sv:
                v = sv[col]
                return (0, v if v is not None else -1) if isinstance(v, (int, float)) or v is None else (1, str(v).lower())
            return (1, str(self.tree.set(i, col)).lower())
        try:
            items.sort(key=key, reverse=rev)
        except TypeError:
            items.sort(key=lambda i: str(key(i)), reverse=rev)
        for idx, i in enumerate(items):
            self.tree.move(i, "", idx)


class Card(ctk.CTkFrame):
    def __init__(self, master, title="", **kw):
        super().__init__(master, fg_color=PANEL, corner_radius=10, border_width=1, border_color=BORDER, **kw)
        if title:
            ctk.CTkLabel(self, text=title, font=(FONT, 14, "bold"), text_color=TEXT, anchor="w").pack(
                fill="x", padx=14, pady=(12, 4))


def btn(master, text, cmd, kind="normal", width=None, **kw):
    colors = {"normal": (PANEL2, "#262c36"), "primary": (ACCENT, "#1f6feb"), "danger": ("#8b1d1d", "#a32121"),
              "success": ("#196c2e", "#238636"), "warn": ("#6b4a00", "#845c00")}
    fg, hover = colors[kind]
    b = ctk.CTkButton(master, text=text, command=cmd, fg_color=fg, hover_color=hover, border_width=1,
                      border_color=BORDER, text_color=TEXT, font=(FONT, 12), height=32, corner_radius=6, **kw)
    if width:
        b.configure(width=width)
    return b


def toolbar(master):
    f = ctk.CTkFrame(master, fg_color="transparent")
    f.pack(fill="x", padx=16, pady=(14, 6))
    return f


def page_title(master, title, subtitle=""):
    f = ctk.CTkFrame(master, fg_color="transparent")
    f.pack(fill="x", padx=16, pady=(16, 0))
    ctk.CTkLabel(f, text=title, font=(FONT, 22, "bold"), text_color=TEXT, anchor="w").pack(fill="x")
    if subtitle:
        ctk.CTkLabel(f, text=subtitle, font=(FONT, 12), text_color=MUTED, anchor="w", justify="left",
                     wraplength=1000).pack(fill="x")
    return f


class ConfirmDialog(ctk.CTkToplevel):
    """
    Muestra TODO lo que se va a hacer (lista + total) y pide confirmación.
    two_step=True: hay que tildar 'Entiendo' y después confirmar otra vez.
    """

    def __init__(self, master, title, message, items=None, total=None, two_step=False, danger=False,
                 ok_text="Confirmar", restore_point_option=False):
        super().__init__(master)
        self.title(title)
        self.geometry("760x560")
        self.configure(fg_color=BG)
        self.result = False
        self.restore_point = tk.BooleanVar(value=get_settings().get("create_restore_point", True))
        self.transient(master)
        ctk.CTkLabel(self, text=title, font=(FONT, 18, "bold"), text_color=RED if danger else TEXT,
                     anchor="w").pack(fill="x", padx=18, pady=(16, 4))
        ctk.CTkLabel(self, text=message, font=(FONT, 12), text_color=TEXT, anchor="w", justify="left",
                     wraplength=710).pack(fill="x", padx=18, pady=(0, 8))
        if items:
            t = DataTree(self, [("item", "Elemento", 520, "w"), ("size", "Tamaño", 110, "e")], height=12)
            t.pack(fill="both", expand=True, padx=18)
            for text, size in items[:5000]:
                t.add([text, human_size(size) if size else "—"], obj=text, sort={"size": size or 0})
            if len(items) > 5000:
                t.add([f"... y {len(items) - 5000} más", ""], obj=None)
        if total is not None:
            ctk.CTkLabel(self, text=f"Total: {human_size(total)}  ·  {len(items or [])} elementos",
                         font=(FONT, 14, "bold"), text_color=ACCENT, anchor="w").pack(fill="x", padx=18, pady=6)
        if restore_point_option:
            ctk.CTkCheckBox(self, text="Crear punto de restauración antes", variable=self.restore_point,
                            text_color=TEXT).pack(anchor="w", padx=18, pady=2)
        self.ack = tk.BooleanVar(value=not two_step)
        if two_step:
            ctk.CTkCheckBox(self, text="Revisé la lista y entiendo que algunos cambios no se pueden deshacer",
                            variable=self.ack, text_color=YELLOW,
                            command=lambda: self.okb.configure(state="normal" if self.ack.get() else "disabled")
                            ).pack(anchor="w", padx=18, pady=4)
        bar = ctk.CTkFrame(self, fg_color="transparent")
        bar.pack(fill="x", padx=18, pady=14)
        btn(bar, "Cancelar", self.destroy).pack(side="right", padx=4)
        self.okb = btn(bar, ok_text, self._ok, "danger" if danger else "primary")
        self.okb.pack(side="right", padx=4)
        if two_step:
            self.okb.configure(state="disabled")
        self.two_step = two_step
        self.after(50, self._grab)

    def _grab(self):
        try:
            self.grab_set()
            self.focus_force()
        except tk.TclError:
            pass

    def _ok(self):
        if self.two_step and not messagebox.askyesno("Última confirmación",
                                                     "Segunda confirmación: ¿ejecutar ahora?", parent=self):
            return
        self.result = True
        self.destroy()

    @classmethod
    def ask(cls, master, *a, **kw) -> tuple[bool, bool]:
        d = cls(master, *a, **kw)
        master.wait_window(d)
        return d.result, d.restore_point.get()


class TextDialog(ctk.CTkToplevel):
    def __init__(self, master, title, text):
        super().__init__(master)
        self.title(title)
        self.geometry("760x480")
        self.configure(fg_color=BG)
        box = ctk.CTkTextbox(self, font=(MONO, 12), fg_color=PANEL, text_color=TEXT, wrap="word")
        box.pack(fill="both", expand=True, padx=12, pady=12)
        box.insert("1.0", text)
        box.configure(state="disabled")
        btn(self, "Cerrar", self.destroy).pack(pady=(0, 12))
        self.transient(master)


# ==========================================================================
# Ventana principal
# ==========================================================================
class App(ctk.CTk):
    def __init__(self):
        super().__init__()
        ctk.set_appearance_mode("dark")
        self.title(f"{APP_NAME} {APP_VERSION}" + ("" if is_admin() else "  —  sin permisos de administrador"))
        self.geometry("1400x860")
        self.minsize(1100, 680)
        self.configure(fg_color=BG)
        self._style()
        self.q: queue.Queue = queue.Queue()
        self.busy = False
        self.cancel_event: threading.Event | None = None
        # Estado compartido entre páginas
        self.report = None
        self.scan_result = None
        self.programs = None

        self.columnconfigure(1, weight=1)
        self.rowconfigure(0, weight=1)
        self._sidebar()
        self.content = ctk.CTkFrame(self, fg_color=BG, corner_radius=0)
        self.content.grid(row=0, column=1, sticky="nsew")
        self._statusbar()
        self.pages: dict[str, ctk.CTkFrame] = {}
        self.current = None
        self.show("dashboard")
        self.after(100, self._poll)
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    def _style(self):
        st = ttk.Style(self)
        st.theme_use("clam")
        st.configure("Dark.TFrame", background=PANEL)
        st.configure("Dark.Treeview", background=PANEL, fieldbackground=PANEL, foreground=TEXT, rowheight=24,
                     bordercolor=BORDER, borderwidth=0, font=(FONT, 10))
        st.configure("Dark.Treeview.Heading", background=PANEL2, foreground=TEXT, relief="flat",
                     font=(FONT, 10, "bold"), bordercolor=BORDER)
        st.map("Dark.Treeview", background=[("selected", "#1f3a5f")], foreground=[("selected", TEXT)])
        st.map("Dark.Treeview.Heading", background=[("active", "#262c36")])
        for o in ("Vertical", "Horizontal"):
            st.configure(f"Dark.{o}.TScrollbar", background=PANEL2, troughcolor=PANEL, bordercolor=PANEL,
                         arrowcolor=MUTED, lightcolor=PANEL2, darkcolor=PANEL2)

    def _sidebar(self):
        sb = ctk.CTkFrame(self, fg_color=PANEL, corner_radius=0, width=220, border_width=0)
        sb.grid(row=0, column=0, sticky="ns")
        sb.grid_propagate(False)
        ctk.CTkLabel(sb, text="DISK HUNTER", font=(FONT, 20, "bold"), text_color=TEXT).pack(pady=(22, 0), padx=16, anchor="w")
        ctk.CTkLabel(sb, text="análisis · limpieza · optimización", font=(MONO, 10), text_color=MUTED).pack(padx=16, anchor="w")
        self.nav_buttons = {}
        items = [("dashboard", "Panel principal"), ("analysis", "Análisis de disco"), ("clean", "Limpieza profunda"),
                 ("programs", "Programas"), ("bloat", "Bloatware"), ("processes", "Procesos e inicio"),
                 ("services", "Servicios"), ("security", "Seguridad"), ("history", "Historial y cuarentena"),
                 ("settings", "Ajustes")]
        ctk.CTkFrame(sb, height=1, fg_color=BORDER).pack(fill="x", padx=12, pady=14)
        for key, label in items:
            b = ctk.CTkButton(sb, text=label, anchor="w", fg_color="transparent", hover_color=PANEL2, text_color=TEXT,
                              font=(FONT, 13), height=36, corner_radius=6, command=lambda k=key: self.show(k))
            b.pack(fill="x", padx=10, pady=1)
            self.nav_buttons[key] = b
        if not is_admin():
            box = ctk.CTkFrame(sb, fg_color="#3d2b00", corner_radius=8)
            box.pack(side="bottom", fill="x", padx=10, pady=12)
            ctk.CTkLabel(box, text="Sin permisos de administrador.\nVarias limpiezas no van a estar disponibles.",
                         font=(FONT, 11), text_color=YELLOW, justify="left", wraplength=180).pack(padx=10, pady=(8, 4))
            btn(box, "Reiniciar como admin", self._elevate, "warn").pack(padx=10, pady=(0, 10), fill="x")

    def _statusbar(self):
        bar = ctk.CTkFrame(self, fg_color=PANEL, corner_radius=0, height=36)
        bar.grid(row=1, column=0, columnspan=2, sticky="ew")
        self.status = ctk.CTkLabel(bar, text="Listo", font=(FONT, 12), text_color=MUTED, anchor="w")
        self.status.pack(side="left", padx=14, fill="x", expand=True)
        self.cancel_btn = btn(bar, "Cancelar", self._cancel, width=90)
        self.progress = ctk.CTkProgressBar(bar, width=260, progress_color=ACCENT)
        self.progress.set(0)

    def _elevate(self):
        if relaunch_as_admin():
            self.destroy()

    def show(self, key):
        builders = {"dashboard": DashboardPage, "analysis": AnalysisPage, "clean": CleanPage,
                    "programs": ProgramsPage, "bloat": BloatPage, "processes": ProcessesPage,
                    "services": ServicesPage, "security": SecurityPage, "history": HistoryPage,
                    "settings": SettingsPage}
        if self.current:
            self.pages[self.current].pack_forget()
            if hasattr(self.pages[self.current], "on_hide"):
                self.pages[self.current].on_hide()
        if key not in self.pages:
            self.pages[key] = builders[key](self.content, self)
        self.pages[key].pack(fill="both", expand=True)
        if hasattr(self.pages[key], "on_show"):
            self.pages[key].on_show()
        for k, b in self.nav_buttons.items():
            b.configure(fg_color=PANEL2 if k == key else "transparent")
        self.current = key

    # ---------------- tareas en segundo plano
    def run_task(self, fn, done=None, label="Trabajando...", cancellable=True, on_error=None):
        """fn(progress, cancel) corre en un hilo; done(resultado) corre en la UI."""
        if self.busy:
            messagebox.showinfo(APP_NAME, "Ya hay una tarea en curso. Esperá a que termine o cancelala.")
            return
        self.busy = True
        self.cancel_event = threading.Event()
        self.set_status(label, 0)
        if cancellable:
            self.cancel_btn.pack(side="right", padx=6, pady=3)
        self.progress.pack(side="right", padx=10)
        self.progress.configure(mode="determinate")
        cancel = self.cancel_event

        def progress(text, frac=None):
            self.q.put(("progress", text, frac))

        def worker():
            try:
                res = fn(progress, cancel)
                self.q.put(("done", done, res))
            except Exception as e:  # noqa: BLE001
                log.exception("Error en tarea")
                self.q.put(("error", on_error, e, traceback.format_exc()))
        threading.Thread(target=worker, daemon=True).start()

    def ui(self, fn, *args):
        """Ejecuta fn en el hilo de la interfaz (seguro desde cualquier hilo)."""
        self.q.put(("call", fn, args))

    def set_status(self, text, frac=None):
        self.status.configure(text=text[:180])
        if frac is None:
            if self.progress.cget("mode") != "indeterminate":
                self.progress.configure(mode="indeterminate")
                self.progress.start()
        else:
            if self.progress.cget("mode") != "determinate":
                self.progress.stop()
                self.progress.configure(mode="determinate")
            self.progress.set(max(0.0, min(1.0, frac)))

    def _finish(self):
        self.busy = False
        self.progress.stop()
        self.progress.pack_forget()
        self.cancel_btn.pack_forget()

    def _poll(self):
        # Se reprograma primero: así sigue funcionando aunque un callback abra un diálogo modal
        self.after(100, self._poll)
        try:
            for _ in range(200):
                msg = self.q.get_nowait()
                kind = msg[0]
                if kind == "progress":
                    self.set_status(msg[1], msg[2])
                elif kind == "done":
                    self._finish()
                    cancelled = self.cancel_event and self.cancel_event.is_set()
                    self.status.configure(text="Cancelado" if cancelled else "Listo")
                    if msg[1]:
                        try:
                            msg[1](msg[2])
                        except Exception:  # noqa: BLE001
                            log.exception("Error en callback")
                            messagebox.showerror(APP_NAME, traceback.format_exc()[-1500:])
                elif kind == "error":
                    self._finish()
                    self.status.configure(text="Error")
                    if msg[1]:
                        msg[1](msg[2])
                    else:
                        messagebox.showerror(APP_NAME, f"Ocurrió un error:\n{msg[2]}\n\nDetalle en el log:\n"
                                             f"{data_dir() / 'logs' / 'diskhunter.log'}")
                elif kind == "call":
                    try:
                        msg[1](*msg[2])
                    except Exception:  # noqa: BLE001
                        log.exception("Error en llamada UI")
        except queue.Empty:
            pass

    def _cancel(self):
        if self.cancel_event:
            self.cancel_event.set()
            self.status.configure(text="Cancelando...")

    def _on_close(self):
        if self.busy and not messagebox.askyesno(APP_NAME, "Hay una tarea en curso. ¿Salir igual?"):
            return
        self.destroy()

    # ---------------- utilidades compartidas
    def ensure_restore_point(self, wanted: bool, then):
        """Crea el punto de restauración (si se pidió) y después ejecuta 'then'."""
        if not wanted or not is_admin():
            then()
            return

        def job(p, c):
            p("Creando punto de restauración...", None)
            return cleaner.create_restore_point("Disk Hunter")

        def done(res):
            ok, msg = res
            if not ok and not messagebox.askyesno(APP_NAME, f"{msg}\n\n¿Continuar sin punto de restauración?"):
                return
            then()
        self.run_task(job, done, "Creando punto de restauración...", cancellable=False)


# ==========================================================================
# PANEL PRINCIPAL
# ==========================================================================
class DashboardPage(ctk.CTkScrollableFrame):
    def __init__(self, master, app: App):
        super().__init__(master, fg_color=BG)
        self.app = app
        page_title(self, "Panel principal", "Estado del disco, puntuación del sistema y acciones rápidas.")
        top = ctk.CTkFrame(self, fg_color="transparent")
        top.pack(fill="x", padx=16, pady=12)
        top.columnconfigure((0, 1, 2), weight=1, uniform="a")

        # Disco
        self.disk_card = Card(top, "Unidad del sistema")
        self.disk_card.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        self.disk_lbl = ctk.CTkLabel(self.disk_card, text="", font=(FONT, 26, "bold"), text_color=TEXT, anchor="w")
        self.disk_lbl.pack(fill="x", padx=14)
        self.disk_bar = ctk.CTkProgressBar(self.disk_card, height=14, progress_color=ACCENT)
        self.disk_bar.pack(fill="x", padx=14, pady=8)
        self.disk_sub = ctk.CTkLabel(self.disk_card, text="", font=(FONT, 12), text_color=MUTED, anchor="w", justify="left")
        self.disk_sub.pack(fill="x", padx=14, pady=(0, 14))

        # Puntuación
        sc = Card(top, "Puntuación de optimización")
        sc.grid(row=0, column=1, sticky="nsew", padx=8)
        self.gauge = tk.Canvas(sc, width=200, height=120, bg=PANEL, highlightthickness=0)
        self.gauge.pack(pady=(0, 4))
        self.score_sub = ctk.CTkLabel(sc, text="Ejecutá el diagnóstico para calcularla.", font=(FONT, 12),
                                      text_color=MUTED)
        self.score_sub.pack(pady=(0, 12))

        # Acciones
        ac = Card(top, "Acciones")
        ac.grid(row=0, column=2, sticky="nsew", padx=(8, 0))
        btn(ac, "DIAGNÓSTICO COMPLETO", self.diagnose, "primary").pack(fill="x", padx=14, pady=(6, 6), ipady=8)
        btn(ac, "OPTIMIZAR AHORA", self.optimize, "success").pack(fill="x", padx=14, pady=6, ipady=8)
        self.ac_note = ctk.CTkLabel(ac, text="Optimizar sólo ejecuta acciones seguras (verdes).\n"
                                    "El resto se sugiere y lo confirmás vos.", font=(FONT, 11), text_color=MUTED,
                                    justify="left")
        self.ac_note.pack(padx=14, pady=(2, 12), anchor="w")

        # Accesos rápidos
        qa = Card(self, "Accesos rápidos")
        qa.pack(fill="x", padx=16, pady=(0, 12))
        row = ctk.CTkFrame(qa, fg_color="transparent")
        row.pack(fill="x", padx=10, pady=(0, 12))
        for key, label in (("analysis", "Análisis"), ("clean", "Limpieza"), ("programs", "Programas"),
                           ("bloat", "Bloatware"), ("processes", "Procesos"), ("services", "Servicios"),
                           ("security", "Seguridad")):
            btn(row, label, lambda k=key: app.show(k)).pack(side="left", padx=4, expand=True, fill="x")

        # Resumen del diagnóstico
        self.summary = Card(self, "Resultado del diagnóstico")
        self.summary.pack(fill="x", padx=16, pady=(0, 12))
        self.kpis = ctk.CTkFrame(self.summary, fg_color="transparent")
        self.kpis.pack(fill="x", padx=10)
        self.rec_frame = ctk.CTkFrame(self.summary, fg_color="transparent")
        self.rec_frame.pack(fill="x", padx=10, pady=(4, 12))
        ctk.CTkLabel(self.rec_frame, text="Todavía no hay diagnóstico.", text_color=MUTED, font=(FONT, 12)).pack(anchor="w", padx=4)
        bar = ctk.CTkFrame(self.summary, fg_color="transparent")
        bar.pack(fill="x", padx=14, pady=(0, 12))
        self.report_btn = btn(bar, "Abrir reporte HTML", self.open_report)
        self.report_btn.pack(side="left")
        self.report_path = None

        self.categories_card = Card(self, "Categorías limpiables (espacio recuperable estimado)")
        self.categories_card.pack(fill="x", padx=16, pady=(0, 16))
        self.cat_tree = DataTree(self.categories_card, [("name", "Categoría", 320, "w"), ("size", "Tamaño", 110, "e"),
                                                        ("risk", "Riesgo", 100, "center"), ("note", "Nota", 380, "w")],
                                 height=10)
        self.cat_tree.pack(fill="x", padx=12, pady=(0, 12))
        self.refresh_disk()
        self.draw_gauge(None)

    def on_show(self):
        self.refresh_disk()

    def refresh_disk(self):
        drive = known_paths()["SYSTEMDRIVE"]
        total, used, free = disk_usage(drive)
        pct = used / total if total else 0
        self.disk_lbl.configure(text=f"{human_size(free)} libres")
        self.disk_bar.set(pct)
        self.disk_bar.configure(progress_color=RED if pct > 0.9 else YELLOW if pct > 0.8 else ACCENT)
        q = cleaner.Quarantine().total_size()
        self.disk_sub.configure(text=f"{drive}  ·  {human_size(used)} usados de {human_size(total)} ({pct:.0%})"
                                + (f"\nEn cuarentena: {human_size(q)} (se libera al vaciarla)" if q else ""))

    def draw_gauge(self, score):
        c = self.gauge
        c.delete("all")
        c.create_arc(20, 20, 180, 180, start=0, extent=180, style="arc", outline=BORDER, width=16)
        if score is not None:
            color = GREEN if score >= 75 else YELLOW if score >= 50 else RED
            c.create_arc(20, 20, 180, 180, start=180, extent=-180 * score / 100, style="arc", outline=color, width=16)
            c.create_text(100, 82, text=str(score), fill=TEXT, font=(FONT, 30, "bold"))
            c.create_text(100, 108, text="de 100", fill=MUTED, font=(FONT, 10))
        else:
            c.create_text(100, 85, text="—", fill=MUTED, font=(FONT, 30, "bold"))

    def diagnose(self):
        import diagnostics

        def job(p, c):
            rep = diagnostics.run_full_diagnosis(p, c)
            path = diagnostics.generate_html_report(rep)
            return rep, path
        self.app.run_task(job, self.show_report, "Diagnóstico completo...")

    def show_report(self, res):
        rep, path = res
        self.app.report = rep
        self.report_path = path
        if rep.programs:
            self.app.programs = rep.programs
        self.draw_gauge(rep.score)
        self.score_sub.configure(text=f"Recuperable estimado: {human_size(rep.recoverable)}")
        self.refresh_disk()
        for w in self.kpis.winfo_children():
            w.destroy()
        kp = [("Limpieza segura", human_size(rep.safe_cleanable)), ("Programas sin uso", f"{len(rep.unused)} · {human_size(rep.unused_size)}"),
              ("Bloatware seguro", f"{sum(1 for a in rep.bloat if a.risk == 'seguro')} · {human_size(rep.bloat_size)}"),
              ("Residuos", human_size(rep.orphan_size)), ("Duplicados", human_size(rep.dup_size)),
              ("Servicios", str(len(rep.service_suggestions))), ("Procesos pesados", human_size(rep.proc_ram)),
              ("Seguridad", f"{sum(1 for f in rep.security if f.severity == 'alta')} altos · "
                            f"{sum(1 for f in rep.security if f.severity == 'media')} medios")]
        for i, (k, v) in enumerate(kp):
            f = ctk.CTkFrame(self.kpis, fg_color=PANEL2, corner_radius=8)
            f.grid(row=i // 4, column=i % 4, sticky="nsew", padx=4, pady=4)
            self.kpis.columnconfigure(i % 4, weight=1)
            ctk.CTkLabel(f, text=k, font=(FONT, 11), text_color=MUTED).pack(anchor="w", padx=10, pady=(8, 0))
            ctk.CTkLabel(f, text=v, font=(FONT, 15, "bold"), text_color=TEXT).pack(anchor="w", padx=10, pady=(0, 8))
        for w in self.rec_frame.winfo_children():
            w.destroy()
        ctk.CTkLabel(self.rec_frame, text="Recomendaciones ordenadas por impacto", font=(FONT, 13, "bold"),
                     text_color=TEXT).pack(anchor="w", padx=4, pady=(8, 4))
        for r in rep.recommendations:
            row = ctk.CTkFrame(self.rec_frame, fg_color=PANEL2, corner_radius=6)
            row.pack(fill="x", pady=2)
            ctk.CTkFrame(row, width=6, height=10, fg_color=RISK_COLORS.get(r["risk"], MUTED), corner_radius=3).pack(side="left", fill="y", padx=(6, 8), pady=6)
            impact = " · ".join(x for x in (human_size(r["size"]) if r["size"] else "",
                                            f"RAM {human_size(r['ram'])}" if r["ram"] else "") if x)
            txt = f"{r['title']}" + (f"   —   {impact}" if impact else "")
            col = ctk.CTkFrame(row, fg_color="transparent")
            col.pack(side="left", fill="x", expand=True, pady=4)
            ctk.CTkLabel(col, text=txt, font=(FONT, 12, "bold"), text_color=TEXT, anchor="w").pack(fill="x")
            if r["detail"]:
                ctk.CTkLabel(col, text=r["detail"][:220], font=(FONT, 11), text_color=MUTED, anchor="w",
                             wraplength=820, justify="left").pack(fill="x")
            mod = {"Limpieza": "clean", "Programas": "programs", "Bloatware": "bloat", "Servicios": "services",
                   "Procesos": "processes", "Seguridad": "security", "Análisis": "analysis", "Cuarentena": "history"}
            btn(row, "Ir", lambda m=mod.get(r["module"], "clean"): self.app.show(m), width=50).pack(side="right", padx=8)
        if rep.errors:
            ctk.CTkLabel(self.rec_frame, text="Partes con errores: " + "; ".join(rep.errors)[:400], text_color=YELLOW,
                         font=(FONT, 11), wraplength=900, justify="left").pack(anchor="w", pady=4)
        self.cat_tree.clear()
        for c in sorted(rep.categories, key=lambda c: -c.size):
            if not c.size and not c.note:
                continue
            self.cat_tree.add([c.cat["name"], human_size(c.size) if c.size else "—",
                               RISK_LABELS.get(c.cat["risk"], ""), c.note], c, {"size": c.size},
                              tags=(risk_tag(c.cat["risk"]),))
        # Las páginas que ya existen se refrescan con los datos nuevos
        if "clean" in self.app.pages:
            self.app.pages["clean"].load_results(rep.categories)

    def optimize(self):
        import diagnostics
        rep = self.app.report
        if rep:
            safe = [c for c in rep.categories if c.cat["risk"] == "seguro" and c.cat.get("default") and c.available and c.size]
            items = [(c.cat["name"], c.size) for c in safe]
            total = sum(c.size for c in safe)
        else:
            items = [(c["name"], 0) for c in CLEAN_CATEGORIES if c["risk"] == "seguro" and c.get("default")]
            total = None
        ok, _rp = ConfirmDialog.ask(self.app, "Optimizar ahora",
                                    "Se van a ejecutar SOLO acciones seguras: temporales, cachés, logs, dumps, "
                                    "caché de Windows Update y miniaturas. Antes se crea un punto de restauración "
                                    "(si está activado en Ajustes). Desinstalar programas, bloatware y servicios "
                                    "quedan como sugerencias.", items, total)
        if not ok:
            return

        def job(p, c):
            return diagnostics.auto_optimize(rep, p, c)

        def done(res):
            self.refresh_disk()
            lines = [f"Espacio liberado (medido en disco): {human_size(res['freed'])}",
                     f"Punto de restauración: {'creado' if res['restore_point'] else 'no creado' if res['restore_point'] is False else 'omitido'}",
                     f"RAM disponible ahora: {human_size(res.get('ram_free'))}", "", "Detalle:"]
            lines += [f"  {s['categoria']}: {human_size(s['liberado'])} ({s['elementos']} elementos)" for s in res["summary"]]
            if res["messages"]:
                lines += ["", "Mensajes:"] + [f"  {m}" for m in res["messages"]]
            if res.get("pending"):
                lines += ["", "Acciones sugeridas que requieren tu confirmación:"]
                lines += [f"  - {r['title']} ({human_size(r['size']) if r['size'] else ''})" for r in res["pending"]]
            TextDialog(self.app, "Resumen de la optimización", "\n".join(lines))
            self.app.report = None
        self.app.run_task(job, done, "Optimizando...")

    def open_report(self):
        if self.report_path and os.path.exists(self.report_path):
            os.startfile(self.report_path)  # type: ignore[attr-defined]
        else:
            messagebox.showinfo(APP_NAME, "Primero ejecutá el diagnóstico completo.")


# ==========================================================================
# ANÁLISIS DE DISCO
# ==========================================================================
class AnalysisPage(ctk.CTkFrame):
    def __init__(self, master, app: App):
        super().__init__(master, fg_color=BG)
        self.app = app
        self.res = None
        self.tm_node = None
        self.tm_rects = []
        page_title(self, "Análisis de disco", "Qué carpetas y archivos ocupan más espacio. Las junctions y enlaces "
                   "simbólicos no se siguen, así que nada se cuenta dos veces.")
        tb = toolbar(self)
        self.drive = ctk.CTkComboBox(tb, values=list_fixed_drives(), width=110)
        self.drive.set(known_paths()["SYSTEMDRIVE"])
        self.drive.pack(side="left")
        btn(tb, "Escanear unidad", self.scan, "primary").pack(side="left", padx=6)
        btn(tb, "Escanear carpeta...", self.scan_folder).pack(side="left", padx=2)
        self.info = ctk.CTkLabel(tb, text="", text_color=MUTED, font=(FONT, 12))
        self.info.pack(side="left", padx=12)

        self.tabs = ctk.CTkTabview(self, fg_color=PANEL, segmented_button_selected_color=ACCENT)
        self.tabs.pack(fill="both", expand=True, padx=16, pady=(0, 16))
        t1 = self.tabs.add("Árbol y mapa")
        t2 = self.tabs.add("Archivos grandes")
        t3 = self.tabs.add("Por tipo")
        t4 = self.tabs.add("Duplicados")
        t5 = self.tabs.add("Archivos de sistema")

        # Árbol + treemap
        pw = tk.PanedWindow(t1, orient="horizontal", bg=PANEL, sashwidth=6, bd=0)
        pw.pack(fill="both", expand=True)
        left = ctk.CTkFrame(pw, fg_color=PANEL)
        self.tree = DataTree(left, [("size", "Tamaño", 90, "e"), ("pct", "%", 60, "e"), ("files", "Archivos", 80, "e"),
                                    ("mod", "Modificado", 90, "center")], tree_mode=True,
                             on_select=self._tree_select, on_double=lambda o: self._open(o))
        self.tree.pack(fill="both", expand=True)
        self.tree.tree.bind("<<TreeviewOpen>>", self._expand)
        tbar = ctk.CTkFrame(left, fg_color="transparent")
        tbar.pack(fill="x", pady=4)
        btn(tbar, "Abrir en Explorador", lambda: self._open(self.tree.selected_objs())).pack(side="left", padx=2)
        btn(tbar, "Enviar a cuarentena", self._quarantine_selected, "warn").pack(side="left", padx=2)
        pw.add(left, minsize=420)
        right = ctk.CTkFrame(pw, fg_color=PANEL)
        self.tm_label = ctk.CTkLabel(right, text="Mapa de calor: clic en una carpeta para entrar, clic derecho para subir",
                                     text_color=MUTED, font=(FONT, 11), anchor="w")
        self.tm_label.pack(fill="x", padx=4)
        self.canvas = tk.Canvas(right, bg=PANEL, highlightthickness=0)
        self.canvas.pack(fill="both", expand=True)
        self.canvas.bind("<Configure>", lambda e: self.draw_treemap())
        self.canvas.bind("<Button-1>", self._tm_click)
        self.canvas.bind("<Button-3>", self._tm_up)
        self.canvas.bind("<Motion>", self._tm_hover)
        pw.add(right, minsize=300)

        # Grandes
        fb = ctk.CTkFrame(t2, fg_color="transparent")
        fb.pack(fill="x", pady=4)
        ctk.CTkLabel(fb, text="Mostrar archivos de más de:", text_color=TEXT).pack(side="left")
        self.big_filter = ctk.CTkSegmentedButton(fb, values=["100 MB", "500 MB", "1 GB", "5 GB"],
                                                 command=lambda v: self.fill_large(), selected_color=ACCENT)
        self.big_filter.set("100 MB")
        self.big_filter.pack(side="left", padx=8)
        btn(fb, "Abrir ubicación", lambda: self._open(self.large.selected_objs())).pack(side="right", padx=2)
        btn(fb, "Enviar seleccionados a cuarentena", self._quarantine_large, "warn").pack(side="right", padx=2)
        self.large = DataTree(t2, [("name", "Archivo", 300, "w"), ("size", "Tamaño", 100, "e"),
                                   ("type", "Tipo", 130, "w"), ("mod", "Modificado", 100, "center"),
                                   ("acc", "Último acceso", 100, "center"), ("path", "Carpeta", 500, "w")], check=True,
                              on_double=lambda o: self._open(o))
        self.large.pack(fill="both", expand=True)

        # Tipos
        self.types = DataTree(t3, [("type", "Tipo", 220, "w"), ("size", "Tamaño", 120, "e"), ("count", "Archivos", 100, "e"),
                                   ("pct", "% del escaneo", 120, "e"), ("exts", "Extensiones principales", 500, "w")])
        self.types.pack(fill="both", expand=True)

        # Duplicados
        db = ctk.CTkFrame(t4, fg_color="transparent")
        db.pack(fill="x", pady=4)
        btn(db, "Buscar duplicados en carpetas de usuario", self.find_dups, "primary").pack(side="left")
        btn(db, "Buscar en carpeta...", self.find_dups_folder).pack(side="left", padx=4)
        btn(db, "Marcar todas las copias menos la más antigua", self._mark_dups).pack(side="left", padx=4)
        btn(db, "Enviar marcadas a cuarentena", self._remove_dups, "danger").pack(side="right")
        self.dup_info = ctk.CTkLabel(t4, text="Compara por tamaño, luego hash parcial y por último SHA-256 completo. "
                                     "Excluye Windows, Archivos de programa y AppData.", text_color=MUTED, anchor="w")
        self.dup_info.pack(fill="x")
        self.dups = DataTree(t4, [("size", "Tamaño", 100, "e"), ("mod", "Modificado", 110, "center"),
                                  ("hash", "SHA-256", 140, "w")], check=True, tree_mode=True,
                             on_double=lambda o: self._open(o))
        self.dups.pack(fill="both", expand=True)

        # Sistema
        self.sysf = ctk.CTkTextbox(t5, font=(MONO, 12), fg_color=PANEL, text_color=TEXT)
        self.sysf.pack(fill="both", expand=True)
        self.sysf.insert("1.0", "Escaneá la unidad del sistema para ver pagefile.sys, hiberfil.sys y swapfile.sys.")

    # ---------- escaneo
    def scan(self, path=None):
        from scanner import DiskScanner
        root = path or self.drive.get()
        thr = get_settings()["large_file_mb"] * 1024 * 1024

        def job(p, c):
            def prog(files, size, cur):
                p(f"{files:,} archivos · {human_size(size)} · {cur}".replace(",", "."), None)
            return DiskScanner(root, thr, prog, c).run()
        self.app.run_task(job, self.show_scan, f"Escaneando {root}...")

    def scan_folder(self):
        d = filedialog.askdirectory()
        if d:
            self.scan(os.path.normpath(d))

    def show_scan(self, res):
        self.res = res
        self.app.scan_result = res
        self.info.configure(text=f"{human_size(res.root.size)} en {res.total_files:,} archivos y {res.total_dirs:,} carpetas · "
                                 f"{res.duration:.0f} s · {len(res.denied_dirs)} carpetas sin acceso".replace(",", "."))
        self.tree.clear()
        root = res.root
        iid = self._insert_node(root, "", root.size)
        self.tree.tree.item(iid, open=True)
        self._fill_children(iid, root)
        self.tm_node = root
        self.draw_treemap()
        self.fill_large()
        self.fill_types()
        self.fill_system()

    def _insert_node(self, node, parent, total):
        pct = node.size / total * 100 if total else 0
        name = node.name if parent else node.path
        if node.denied:
            name += "  (sin acceso)"
        iid = self.tree.add([human_size(node.size), f"{pct:.1f}", f"{node.files:,}".replace(",", "."),
                             fmt_date(node.mtime)], node, {"size": node.size, "files": node.files, "pct": pct},
                            parent=parent, text=name, tags=("muted",) if node.denied else ())
        if node.children or node.top_files:
            self.tree.tree.insert(iid, "end", text="...", values=("", "", "", ""))
        return iid

    def _fill_children(self, iid, node):
        for ch in self.tree.tree.get_children(iid):
            if self.tree.objs.get(ch) is None:
                self.tree.tree.delete(ch)
        total = self.res.root.size or 1
        for child in node.sorted_children()[:400]:
            self._insert_node(child, iid, total)
        for f in node.top_files[:15]:
            if f.size > 10 * 1024 * 1024:
                self.tree.add([human_size(f.size), f"{f.size / total * 100:.1f}", "", fmt_date(f.mtime)], f,
                              {"size": f.size}, parent=iid, text=os.path.basename(f.path), tags=("accent",))

    def _expand(self, _e):
        iid = self.tree.tree.focus()
        node = self.tree.objs.get(iid)
        kids = self.tree.tree.get_children(iid)
        if node is not None and hasattr(node, "children") and kids and self.tree.objs.get(kids[0]) is None:
            self._fill_children(iid, node)

    def _tree_select(self, objs):
        if objs and hasattr(objs[0], "children"):
            self.tm_node = objs[0]
            self.draw_treemap()

    # ---------- treemap
    def draw_treemap(self):
        from scanner import squarify
        c = self.canvas
        c.delete("all")
        self.tm_rects = []
        node = self.tm_node
        if not node:
            return
        w, h = c.winfo_width(), c.winfo_height()
        if w < 50 or h < 50:
            return
        self.tm_label.configure(text=f"{node.path}  ·  {human_size(node.size)}   (clic: entrar · clic derecho: subir)")
        items = [(ch.size, ch) for ch in node.children if ch.size > 0]
        shown = sum(s for s, _ in items)
        for f in node.top_files:
            items.append((f.size, f))
            shown += f.size
        rest = node.size - shown
        if rest > node.size * 0.01:
            items.append((rest, None))
        items.sort(key=lambda x: x[0], reverse=True)
        items = items[:120]
        rects = squarify([s for s, _ in items], 2, 2, w - 4, h - 4)
        palette = ["#1f6feb", "#238636", "#8957e5", "#bf4b8a", "#9e6a03", "#1b7c83", "#da3633", "#3d5a80"]
        for i, ((size, obj), (x, y, rw, rh)) in enumerate(zip(items, rects)):
            if rw < 1 or rh < 1:
                continue
            if obj is None:
                color, label = "#30363d", "otros archivos"
            elif hasattr(obj, "children"):
                color, label = palette[i % len(palette)], obj.name
            else:
                t = _EXT_TYPE.get(os.path.splitext(obj.path)[1].lower(), "Otros")
                color, label = TYPE_COLORS.get(t, "#6e7681"), os.path.basename(obj.path)
            c.create_rectangle(x, y, x + rw, y + rh, fill=color, outline=BG, width=2)
            if rw > 70 and rh > 30:
                c.create_text(x + 6, y + 5, anchor="nw", text=label[:int(rw / 7)], fill="white", font=(FONT, 10, "bold"))
                c.create_text(x + 6, y + 21, anchor="nw", text=human_size(size), fill="#e6edf3", font=(FONT, 9))
            self.tm_rects.append((x, y, x + rw, y + rh, obj, size))

    def _hit(self, e):
        for x1, y1, x2, y2, obj, size in self.tm_rects:
            if x1 <= e.x <= x2 and y1 <= e.y <= y2:
                return obj, size
        return None, 0

    def _tm_click(self, e):
        obj, _s = self._hit(e)
        if obj is not None and hasattr(obj, "children") and obj.children:
            self.tm_node = obj
            self.draw_treemap()

    def _tm_up(self, _e):
        if self.tm_node and self.tm_node.parent:
            self.tm_node = self.tm_node.parent
            self.draw_treemap()

    def _tm_hover(self, e):
        obj, size = self._hit(e)
        if obj is None:
            return
        path = obj.path if hasattr(obj, "path") else ""
        self.app.status.configure(text=f"{path}  ·  {human_size(size)}")

    # ---------- listas
    def fill_large(self):
        if not self.res:
            return
        lim = {"100 MB": 100, "500 MB": 500, "1 GB": 1024, "5 GB": 5120}[self.big_filter.get()] * 1024 * 1024
        self.large.clear()
        for f in self.res.large_files:
            if f.size < lim:
                continue
            t = _EXT_TYPE.get(os.path.splitext(f.path)[1].lower(), "Otros")
            sysfile = os.path.basename(f.path).lower() in ("pagefile.sys", "hiberfil.sys", "swapfile.sys")
            self.large.add([os.path.basename(f.path), human_size(f.size), t, fmt_date(f.mtime), fmt_date(f.atime),
                            os.path.dirname(f.path)], f, {"size": f.size, "mod": f.mtime, "acc": f.atime},
                           tags=("muted",) if sysfile else ())

    def fill_types(self):
        self.types.clear()
        total = sum(v[0] for v in self.res.by_type.values()) or 1
        for t, (size, count) in sorted(self.res.by_type.items(), key=lambda x: -x[1][0]):
            exts = [e for e, _v in sorted(((e, v) for e, v in self.res.by_ext.items()
                                           if _EXT_TYPE.get(e, "Otros") == t), key=lambda x: -x[1][0])[:8]]
            self.types.add([t, human_size(size), f"{count:,}".replace(",", "."), f"{size / total * 100:.1f}%",
                            " ".join(exts)], t, {"size": size, "count": count, "pct": size})

    def fill_system(self):
        lines = []
        for f in self.res.system_files:
            lines.append(f"{os.path.basename(f.path):<16} {human_size(f.size):>10}   {f.path}")
        info = cleaner.pagefile_info()
        lines += ["", f"RAM instalada: {human_size(info['ram'])}",
                  f"Paginación administrada por Windows: {'sí' if info['auto'] else 'no'}", ""]
        if info["tip"]:
            lines.append(info["tip"])
        hib = cleaner.hiberfil_size()
        if hib:
            lines += ["", f"hiberfil.sys ocupa {human_size(hib)}. En 'Limpieza profunda' podés desactivar la hibernación "
                      "o pasarla a modo reducido (mantiene el inicio rápido)."]
        self.sysf.delete("1.0", "end")
        self.sysf.insert("1.0", "\n".join(lines) or "No se encontraron archivos de sistema en la raíz.")

    # ---------- acciones
    def _open(self, objs):
        if objs:
            open_in_explorer(objs[0].path)

    def _quarantine(self, paths):
        paths = [p for p in paths if p]
        from utils import is_protected_path
        blocked = [p for p in paths if is_protected_path(p) or os.path.basename(p).lower() in
                   ("pagefile.sys", "hiberfil.sys", "swapfile.sys")]
        paths = [p for p in paths if p not in blocked]
        if blocked:
            messagebox.showwarning(APP_NAME, "Estos elementos están protegidos y se omiten:\n" + "\n".join(blocked[:10]))
        if not paths:
            return
        sizes = [(p, os.path.getsize(p) if os.path.isfile(p) else 0) for p in paths]
        ok, _ = ConfirmDialog.ask(self.app, "Enviar a cuarentena",
                                  "Se mueven a la cuarentena (C:\\DiskHunter_Cuarentena). Podés restaurarlos desde "
                                  "'Historial y cuarentena'. El espacio se libera al vaciarla.", sizes,
                                  sum(s for _p, s in sizes))
        if not ok:
            return

        def job(p, c):
            q = cleaner.Quarantine()
            b = q.new_batch("Análisis de disco")
            moved = 0
            for i, path in enumerate(paths):
                p(f"Moviendo {path}", i / len(paths))
                moved += q.move(path, b, "dir" if os.path.isdir(path) else "file")
            add_history("Cuarentena manual", f"{len(paths)} elementos", 0, {"lote": b, "movido": moved})
            return moved
        self.app.run_task(job, lambda m: messagebox.showinfo(APP_NAME, f"Movido a cuarentena: {human_size(m)}"),
                          "Moviendo a cuarentena...")

    def _quarantine_selected(self):
        self._quarantine([o.path for o in self.tree.selected_objs()])

    def _quarantine_large(self):
        self._quarantine([o.path for o in self.large.checked_objs()] or [o.path for o in self.large.selected_objs()])

    def find_dups(self, roots=None):
        from scanner import find_duplicates
        up = known_paths()["USERPROFILE"]
        roots = roots or [os.path.join(up, d) for d in ("Documents", "Downloads", "Desktop", "Pictures", "Videos",
                                                        "Music", "OneDrive")]
        mb = get_settings()["duplicate_min_mb"]

        def job(p, c):
            return find_duplicates(roots, mb * 1024 * 1024, p, c)
        self.app.run_task(job, self.show_dups, "Buscando duplicados...")

    def find_dups_folder(self):
        d = filedialog.askdirectory()
        if d:
            self.find_dups([os.path.normpath(d)])

    def show_dups(self, groups):
        self.dups.clear()
        total = 0
        for g in groups:
            total += g["wasted"]
            parent = self.dups.add([human_size(g["size"]), f"{len(g['files'])} copias", g["hash"][:16]], None,
                                   {"size": g["wasted"]}, text=f"{os.path.basename(g['files'][0][0])}  ·  desperdicio "
                                   f"{human_size(g['wasted'])}", open_=False)

            class F:
                pass
            for i, (path, mtime) in enumerate(g["files"]):
                f = F()
                f.path, f.size, f.first = path, g["size"], i == 0
                self.dups.add([human_size(g["size"]), fmt_date(mtime), "más antiguo (conservar)" if i == 0 else ""],
                              f, parent=parent, text=path, tags=("green",) if i == 0 else ())
        self.dup_info.configure(text=f"{len(groups)} grupos · {human_size(total)} recuperables")

    def _mark_dups(self):
        for iid, obj in self.dups.objs.items():
            if obj is not None:
                self.dups.set_checked(iid, not obj.first)

    def _remove_dups(self):
        objs = [self.dups.objs[i] for i in self.dups.checked if self.dups.objs.get(i) is not None]
        # Seguridad: nunca borrar TODAS las copias de un grupo
        for parent in self.dups.tree.get_children():
            kids = self.dups.tree.get_children(parent)
            if kids and all(k in self.dups.checked for k in kids):
                messagebox.showerror(APP_NAME, "Marcaste todas las copias de un grupo. Dejá al menos una sin marcar.")
                return
        self._quarantine([o.path for o in objs])


# ==========================================================================
# LIMPIEZA PROFUNDA
# ==========================================================================
class CleanPage(ctk.CTkFrame):
    def __init__(self, master, app: App):
        super().__init__(master, fg_color=BG)
        self.app = app
        self.results = []
        page_title(self, "Limpieza profunda", "Analizá, revisá qué se va a borrar y confirmá. Verde = seguro, "
                   "amarillo = revisar, rojo = avanzado.")
        tb = toolbar(self)
        btn(tb, "Analizar", self.analyze, "primary").pack(side="left")
        btn(tb, "Marcar sólo seguras", lambda: self.cats.check_where(lambda r: r.cat["risk"] == "seguro" and r.size)).pack(side="left", padx=6)
        btn(tb, "Desmarcar todo", lambda: self.cats.check_where(lambda r: False)).pack(side="left")
        ctk.CTkLabel(tb, text="Hibernación:", text_color=MUTED).pack(side="left", padx=(16, 4))
        self.hiber = ctk.CTkSegmentedButton(tb, values=["Desactivar", "Reducido"], selected_color=ACCENT)
        self.hiber.set("Desactivar")
        self.hiber.pack(side="left")
        self.clean_btn = btn(tb, "LIMPIAR SELECCIONADO", self.clean, "danger")
        self.clean_btn.pack(side="right")
        self.total_lbl = ctk.CTkLabel(tb, text="", font=(FONT, 14, "bold"), text_color=ACCENT)
        self.total_lbl.pack(side="right", padx=12)

        pw = tk.PanedWindow(self, orient="vertical", bg=BG, sashwidth=6, bd=0)
        pw.pack(fill="both", expand=True, padx=16, pady=(0, 16))
        top = ctk.CTkFrame(pw, fg_color=PANEL)
        self.cats = DataTree(top, [("group", "Grupo", 170, "w"), ("name", "Categoría", 300, "w"),
                                   ("size", "Tamaño", 100, "e"), ("count", "Elementos", 90, "e"),
                                   ("risk", "Riesgo", 90, "center"), ("note", "Nota", 360, "w")],
                             check=True, height=14, on_select=self.show_items)
        self.cats.on_check = self.update_total
        self.cats.pack(fill="both", expand=True)
        pw.add(top, minsize=260)
        bottom = ctk.CTkFrame(pw, fg_color=PANEL)
        self.desc = ctk.CTkLabel(bottom, text="Seleccioná una categoría para ver exactamente qué incluye.",
                                 text_color=MUTED, anchor="w", justify="left", wraplength=1100)
        self.desc.pack(fill="x", padx=6, pady=4)
        self.items = DataTree(bottom, [("path", "Ruta / elemento", 640, "w"), ("size", "Tamaño", 100, "e"),
                                       ("count", "Archivos", 90, "e"), ("detail", "Detalle", 300, "w")],
                              check=True, height=8, on_double=lambda o: o and open_in_explorer(o[0].path))
        self.items.on_check = self._item_checked
        self.items.pack(fill="both", expand=True)
        pw.add(bottom, minsize=180)
        self.current = None

    def on_show(self):
        if not self.results and self.app.report:
            self.load_results(self.app.report.categories)

    def analyze(self):
        s = get_settings()

        def job(p, c):
            out = []
            for i, cat in enumerate(CLEAN_CATEGORIES):
                if c.is_set():
                    break
                p(f"Analizando {cat['name']}...", i / len(CLEAN_CATEGORIES))
                out.append(cleaner.analyze_category(cat, s, c))
            return out
        self.app.run_task(job, self.load_results, "Analizando categorías...")

    def load_results(self, results):
        self.results = results
        self.cats.clear()
        for r in results:
            tag = risk_tag(r.cat["risk"]) if r.available else "muted"
            size = (human_size(r.size) + (" (aprox.)" if r.estimated else "")) if r.size else ("?" if r.estimated else "—")
            checked = r.available and r.cat.get("default") and r.cat["risk"] == "seguro" and (r.size > 0 or r.cat["id"] == "dns_cache")
            self.cats.add([r.cat["group"], r.cat["name"], size, r.count or "", RISK_LABELS.get(r.cat["risk"], ""),
                           r.note], r, {"size": r.size, "count": r.count}, tags=(tag,), checked=checked)
        self.update_total()

    def update_total(self):
        sel = [self.cats.objs[i] for i in self.cats.checked]
        total = sum(sum(it.size for it in r.items if it.selected) if r.items else r.size for r in sel)
        self.total_lbl.configure(text=f"Seleccionado: {human_size(total)}")

    def show_items(self, objs):
        if not objs:
            return
        r = objs[0]
        self.current = r
        self.desc.configure(text=f"{r.cat['name']}: {r.cat['desc']}" + (f"\n{r.note}" if r.note else ""))
        self.items.clear()
        for it in r.items[:3000]:
            self.items.add([it.path, human_size(it.size) if it.size else "—", it.count or "", it.detail], it,
                           {"size": it.size, "count": it.count}, checked=it.selected)

    def _item_checked(self):
        for iid, it in self.items.objs.items():
            if it is not None:
                it.selected = iid in self.items.checked
        self.update_total()

    def clean(self):
        sel = [self.cats.objs[i] for i in self.cats.checked if self.cats.objs.get(i)]
        sel = [r for r in sel if r.available]
        if not sel:
            messagebox.showinfo(APP_NAME, "No hay categorías seleccionadas (o requieren administrador).")
            return
        s = get_settings()
        s["hiber_mode"] = "reduced" if self.hiber.get() == "Reducido" else "off"
        items = []
        for r in sel:
            chosen = [it for it in r.items if it.selected]
            if r.items and not chosen:
                continue
            for it in chosen[:200]:
                items.append((f"[{r.cat['name']}] {it.path}", it.size))
            if not r.items:
                items.append((f"[{r.cat['name']}]", r.size))
        total = sum(s_ for _t, s_ in items)
        risky = any(r.cat["risk"] != "seguro" for r in sel)
        ok, rp = ConfirmDialog.ask(self.app, "Confirmar limpieza",
                                   "Se va a limpiar lo siguiente. Los temporales y cachés se borran directamente; "
                                   "las Descargas y los MSI huérfanos van a cuarentena. Windows.old, WinSxS, "
                                   "hibernación y drivers no se pueden deshacer desde acá.",
                                   items, total, two_step=risky, danger=risky, restore_point_option=True)
        if not ok:
            return

        def go():
            def job(p, c):
                return cleaner.run_cleanup(sel, s, p, c, "Limpieza profunda")

            def done(res):
                lines = [f"Liberado (medido en disco): {human_size(res['freed_real'])}",
                         f"Calculado por categoría: {human_size(res['freed_calc'])}",
                         f"Movido a cuarentena: {human_size(res['quarantined'])} (se libera al vaciarla)", ""]
                lines += [f"  {x['categoria']}: {human_size(x['liberado'])} · {x['elementos']} elementos" for x in res["summary"]]
                if res["messages"]:
                    lines += ["", "Avisos:"] + [f"  {m}" for m in res["messages"]]
                TextDialog(self.app, "Limpieza terminada", "\n".join(lines))
                if "dashboard" in self.app.pages:
                    self.app.pages["dashboard"].refresh_disk()
                self.analyze()
            self.app.run_task(job, done, "Limpiando...")
        self.app.ensure_restore_point(rp, go)


# ==========================================================================
# PROGRAMAS
# ==========================================================================
class ProgramsPage(ctk.CTkFrame):
    def __init__(self, master, app: App):
        super().__init__(master, fg_color=BG)
        self.app = app
        self.progs = []
        page_title(self, "Programas instalados", "Último uso real (UserAssist + Prefetch), tamaño en disco y "
                   "desinstalación completa: desinstalador nativo + búsqueda de residuos.")
        tb = toolbar(self)
        btn(tb, "Cargar / actualizar", self.load, "primary").pack(side="left")
        self.search = ctk.CTkEntry(tb, placeholder_text="Buscar...", width=200)
        self.search.pack(side="left", padx=6)
        self.search.bind("<KeyRelease>", lambda e: self.fill())
        self.filter = ctk.CTkSegmentedButton(tb, values=["Todos", "Sin uso", "Pesados (>1 GB)", "Recientes (30 d)", "PUP"],
                                             command=lambda v: self.fill(), selected_color=ACCENT)
        self.filter.set("Todos")
        self.filter.pack(side="left", padx=6)
        self.days = ctk.CTkComboBox(tb, values=["90", "180", "365"], width=80, command=lambda v: self._set_days(v))
        self.days.set(str(get_settings()["unused_days"]))
        ctk.CTkLabel(tb, text="días sin uso:", text_color=MUTED).pack(side="left", padx=(6, 2))
        self.days.pack(side="left")
        self.count = ctk.CTkLabel(tb, text="", text_color=MUTED)
        self.count.pack(side="right")

        self.tree = DataTree(self, [("name", "Nombre", 300, "w"), ("ver", "Versión", 100, "w"), ("pub", "Editor", 170, "w"),
                                    ("size", "Tamaño", 90, "e"), ("inst", "Instalado", 90, "center"),
                                    ("last", "Último uso", 90, "center"), ("days", "Días", 60, "e"),
                                    ("runs", "Ejecuc.", 60, "e"), ("src", "Fuente", 100, "w"), ("flag", "Estado", 200, "w")],
                             check=True, height=18)
        self.tree.pack(fill="both", expand=True, padx=16)
        bb = ctk.CTkFrame(self, fg_color="transparent")
        bb.pack(fill="x", padx=16, pady=10)
        btn(bb, "Desinstalar marcados (con residuos)", self.uninstall, "danger").pack(side="left")
        btn(bb, "Sólo buscar residuos", self.only_residuals).pack(side="left", padx=6)
        btn(bb, "Carpetas huérfanas", self.orphans, "warn").pack(side="left", padx=6)
        btn(bb, "Accesos directos rotos", self.broken_links).pack(side="left", padx=6)
        btn(bb, "Abrir ubicación", self._open).pack(side="left", padx=6)
        btn(bb, "Exportar CSV/TXT", self.export).pack(side="right")

    def on_show(self):
        if not self.progs and self.app.programs:
            self.progs = self.app.programs
            self.fill()

    def _set_days(self, v):
        s = get_settings()
        s["unused_days"] = int(v)
        save_settings(s)
        self.fill()

    def load(self):
        import programs as pg

        def job(p, c):
            p("Leyendo registro...", None)
            progs = pg.get_installed_programs()
            pg.enrich_usage(progs, True, p, c)
            return progs
        self.app.run_task(job, self._loaded, "Cargando programas...")

    def _loaded(self, progs):
        self.progs = progs
        self.app.programs = progs
        self.fill()

    def fill(self):
        now = time.time()
        days = int(self.days.get() or 180)
        q = self.search.get().lower().strip()
        f = self.filter.get()
        self.tree.clear()
        shown = total = 0
        for p in self.progs:
            ref = p.last_used or p.install_date
            unused = bool(ref and ref < now - days * 86400)
            if q and q not in p.name.lower() and q not in p.publisher.lower():
                continue
            if f == "Sin uso" and not unused:
                continue
            if f == "Pesados (>1 GB)" and p.size < 1024 ** 3:
                continue
            if f == "Recientes (30 d)" and not (p.install_date and p.install_date > now - 30 * 86400):
                continue
            if f == "PUP" and not p.pup:
                continue
            d = int((now - p.last_used) / 86400) if p.last_used else None
            flags = []
            if p.pup:
                flags.append("PUP: " + p.pup)
            if unused:
                flags.append(f"Sin uso > {days} días" if p.last_used else "Nunca se detectó uso")
            tag = "red" if p.pup else "yellow" if unused else ""
            self.tree.add([p.name, p.version, p.publisher, human_size(p.size) if p.size else "—", fmt_date(p.install_date),
                           fmt_date(p.last_used), d if d is not None else "—", p.run_count or "", p.last_used_source,
                           " · ".join(flags)], p,
                          {"size": p.size, "inst": p.install_date or 0, "last": p.last_used or 0,
                           "days": d if d is not None else 99999, "runs": p.run_count}, tags=(tag,) if tag else ())
            shown += 1
            total += p.size
        self.count.configure(text=f"{shown} programas · {human_size(total)}")

    def _open(self):
        for p in self.tree.selected_objs()[:1]:
            open_in_explorer(p.base_dir)

    def export(self):
        import programs as pg
        if not self.progs:
            return
        path = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV", "*.csv"), ("Texto", "*.txt")],
                                            initialfile="programas_instalados.csv")
        if path:
            pg.export_programs(self.progs, path)
            messagebox.showinfo(APP_NAME, f"Exportado: {path}")

    def uninstall(self):
        sel = self.tree.checked_objs() or self.tree.selected_objs()
        if not sel:
            messagebox.showinfo(APP_NAME, "Marcá uno o más programas.")
            return
        ok, rp = ConfirmDialog.ask(self.app, "Desinstalar programas",
                                   "Para cada programa: 1) se ejecuta su desinstalador original, 2) se buscan "
                                   "carpetas, claves de registro, accesos directos, tareas y servicios que hayan "
                                   "quedado, y 3) te muestro los residuos para que elijas qué borrar.",
                                   [(f"{p.name} {p.version}", p.size) for p in sel], sum(p.size for p in sel),
                                   two_step=True, danger=True, restore_point_option=True)
        if ok:
            self.app.ensure_restore_point(rp, lambda: UninstallWizard(self.app, sel, self.progs, self.load))

    def only_residuals(self):
        sel = self.tree.selected_objs() or self.tree.checked_objs()
        if sel:
            UninstallWizard(self.app, sel[:1], self.progs, self.load, skip_native=True)

    def orphans(self):
        import programs as pg
        progs = self.progs

        def job(p, c):
            pr = progs or pg.get_installed_programs()
            return pg.find_orphan_folders(pr, lambda t: p(t, None), c)
        self.app.run_task(job, lambda res: ResidualDialog(self.app, "Carpetas huérfanas", res,
                                                          "Carpetas que no corresponden a ningún programa instalado, "
                                                          "proceso, servicio ni acceso directo. Confianza alta = sin "
                                                          "cambios hace más de 60 días. Van a cuarentena."),
                          "Buscando carpetas huérfanas...")

    def broken_links(self):
        import programs as pg
        self.app.run_task(lambda p, c: pg.broken_shortcuts(),
                          lambda res: ResidualDialog(self.app, "Accesos directos rotos", res,
                                                     "Accesos directos cuyo destino ya no existe."),
                          "Buscando accesos directos rotos...")


class ResidualDialog(ctk.CTkToplevel):
    """Lista de residuos con casillas; borra los marcados (con cuarentena/respaldo)."""

    def __init__(self, app: App, title, residuals, message="", on_done=None, on_close=None):
        super().__init__(app)
        self.app = app
        self.on_done = on_done
        self.on_close = on_close
        self.protocol("WM_DELETE_WINDOW", self.destroy)
        self.title(title)
        self.geometry("1050x620")
        self.configure(fg_color=BG)
        ctk.CTkLabel(self, text=title, font=(FONT, 18, "bold"), text_color=TEXT, anchor="w").pack(fill="x", padx=16, pady=(14, 0))
        ctk.CTkLabel(self, text=message, text_color=MUTED, anchor="w", justify="left", wraplength=1000).pack(fill="x", padx=16)
        self.tree = DataTree(self, [("kind", "Tipo", 110, "w"), ("path", "Ruta / clave", 520, "w"), ("size", "Tamaño", 90, "e"),
                                    ("conf", "Confianza", 80, "center"), ("detail", "Detalle", 320, "w")], check=True,
                             on_double=lambda o: o and open_in_explorer(o[0].path))
        self.tree.pack(fill="both", expand=True, padx=16, pady=8)
        for r in residuals:
            self.tree.add([r.kind, r.path, human_size(r.size) if r.size else "—", r.confidence, r.detail], r,
                          {"size": r.size}, tags=("green",) if r.confidence == "alta" else ("yellow",), checked=r.selected)
        self.total = ctk.CTkLabel(self, text="", text_color=ACCENT, font=(FONT, 13, "bold"))
        self.total.pack(anchor="w", padx=16)
        self.tree.on_check = self._upd
        self._upd()
        bar = ctk.CTkFrame(self, fg_color="transparent")
        bar.pack(fill="x", padx=16, pady=12)
        btn(bar, "Marcar confianza alta", lambda: self.tree.check_where(lambda r: r.confidence == "alta")).pack(side="left")
        btn(bar, "Desmarcar todo", lambda: self.tree.check_where(lambda r: False)).pack(side="left", padx=6)
        btn(bar, "Cerrar", self.destroy).pack(side="right")
        btn(bar, "Eliminar marcados", self.remove, "danger").pack(side="right", padx=6)
        if not residuals:
            ctk.CTkLabel(self, text="No se encontró nada. Limpio.", text_color=GREEN).pack()
        self.transient(app)

    def _upd(self):
        objs = self.tree.checked_objs()
        self.total.configure(text=f"Marcados: {len(objs)} · {human_size(sum(r.size for r in objs))}")

    def destroy(self):
        cb, self.on_close = self.on_close, None
        super().destroy()
        if cb:
            self.app.after(10, cb)

    def remove(self):
        import programs as pg
        objs = self.tree.checked_objs()
        if not objs:
            return
        for r in self.tree.objs.values():
            if r is not None:
                r.selected = r in objs
        if not messagebox.askyesno(APP_NAME, f"¿Eliminar {len(objs)} elementos?\n\nCarpetas y archivos van a "
                                   "cuarentena; las claves de registro, tareas y servicios se respaldan antes de borrar.",
                                   parent=self):
            return

        def job(p, c):
            q = cleaner.Quarantine()
            b = q.new_batch(self.title())
            p("Eliminando residuos...", None)
            res = pg.remove_residuals(objs, q, b)
            add_history("Residuos", self.title(), 0, {"elementos": res[1], "cuarentena": res[0], "lote": b})
            return res

        def done(res):
            freed, n, errors = res
            msg = f"Eliminados {n} elementos · {human_size(freed)} enviados a cuarentena."
            if errors:
                msg += "\n\nNo se pudieron eliminar:\n" + "\n".join(errors[:12])
            messagebox.showinfo(APP_NAME, msg, parent=self if self.winfo_exists() else None)
            if self.on_done:
                self.on_done()
            if self.winfo_exists():
                self.destroy()
        self.app.run_task(job, done, "Eliminando residuos...", cancellable=False)


class UninstallWizard(ctk.CTkToplevel):
    """Desinstalación estilo Revo: nativo -> espera -> residuos -> borrar."""

    def __init__(self, app: App, progs, all_progs, on_finish=None, skip_native=False):
        super().__init__(app)
        self.app = app
        self.queue = list(progs)
        self.all = all_progs
        self.on_finish = on_finish
        self.skip_native = skip_native
        self.stop_wait = threading.Event()
        self.title("Desinstalación completa")
        self.geometry("620x260")
        self.configure(fg_color=BG)
        self.lbl = ctk.CTkLabel(self, text="", font=(FONT, 16, "bold"), text_color=TEXT, wraplength=580)
        self.lbl.pack(pady=(24, 6), padx=16)
        self.sub = ctk.CTkLabel(self, text="", text_color=MUTED, wraplength=580)
        self.sub.pack(padx=16)
        self.pb = ctk.CTkProgressBar(self, mode="indeterminate", progress_color=ACCENT)
        self.pb.pack(fill="x", padx=30, pady=16)
        self.pb.start()
        self.done_btn = btn(self, "El desinstalador ya terminó: buscar residuos", self._continue, "primary")
        self.done_btn.pack(pady=4)
        self.transient(app)
        self.next()

    def next(self):
        if not self.queue:
            self.destroy()
            if self.on_finish:
                self.on_finish()
            return
        self.cur = self.queue.pop(0)
        self.stop_wait.clear()
        self.lbl.configure(text=self.cur.name)
        if self.skip_native:
            self._scan()
            return
        self.sub.configure(text="Ejecutando el desinstalador original. Seguí sus pasos en la ventana que se abre.")
        threading.Thread(target=self._run_native, daemon=True).start()

    def _run_native(self):
        import programs as pg
        pg.run_native_uninstaller(self.cur, status_cb=lambda t: self.app.ui(lambda: self.sub.configure(text=t)),
                                  stop_waiting=self.stop_wait)
        self.app.ui(self._scan)

    def _continue(self):
        self.stop_wait.set()

    def _scan(self):
        import programs as pg
        if not self.winfo_exists():
            return
        self.sub.configure(text="Buscando residuos (carpetas, registro, accesos directos, tareas, servicios)...")
        cur = self.cur

        def work():
            others = [p for p in self.all if p is not cur and pg.program_still_installed(p)] if self.all else []
            res = pg.find_residuals(cur, others, True, lambda t: self.app.ui(lambda: self.sub.configure(text=t)))
            still = pg.program_still_installed(cur)
            self.app.ui(self._show, res, still)
        threading.Thread(target=work, daemon=True).start()

    def _show(self, res, still):
        msg = (f"Residuos de '{self.cur.name}'." +
               (" ATENCIÓN: el programa sigue figurando como instalado (¿se canceló el desinstalador?). "
                "Revisá antes de borrar." if still and not self.skip_native else ""))
        self.withdraw()
        ResidualDialog(self.app, f"Residuos: {self.cur.name}", res, msg, on_close=lambda: self._after(len(res)))

    def _after(self, n):
        add_history("Desinstalación", self.cur.name, 0, {"residuos": n})
        if self.winfo_exists():
            self.deiconify()
            self.next()


# ==========================================================================
# BLOATWARE
# ==========================================================================
class BloatPage(ctk.CTkFrame):
    def __init__(self, master, app: App):
        super().__init__(master, fg_color=BG)
        self.app = app
        page_title(self, "Bloatware de Windows", "Apps preinstaladas (UWP), OneDrive y ajustes de publicidad y "
                   "telemetría. Se usa Remove-AppxPackage y, opcionalmente, se quita el paquete aprovisionado para "
                   "que no vuelva en usuarios nuevos.")
        tabs = ctk.CTkTabview(self, fg_color=PANEL, segmented_button_selected_color=ACCENT)
        tabs.pack(fill="both", expand=True, padx=16, pady=(8, 16))
        t1, t2, t3 = tabs.add("Apps preinstaladas"), tabs.add("OneDrive"), tabs.add("Publicidad y telemetría")
        tb = ctk.CTkFrame(t1, fg_color="transparent")
        tb.pack(fill="x", pady=4)
        btn(tb, "Detectar", self.load, "primary").pack(side="left")
        btn(tb, "Marcar seguras", lambda: self.tree.check_where(lambda a: a.risk == "seguro")).pack(side="left", padx=6)
        btn(tb, "Desmarcar", lambda: self.tree.check_where(lambda a: False)).pack(side="left")
        self.prov = tk.BooleanVar(value=True)
        ctk.CTkCheckBox(tb, text="Quitar también el aprovisionado", variable=self.prov, text_color=TEXT).pack(side="left", padx=12)
        btn(tb, "ELIMINAR MARCADAS", self.remove, "danger").pack(side="right")
        self.tot = ctk.CTkLabel(tb, text="", text_color=ACCENT, font=(FONT, 13, "bold"))
        self.tot.pack(side="right", padx=10)
        self.tree = DataTree(t1, [("name", "App", 240, "w"), ("cat", "Categoría", 170, "w"), ("size", "Tamaño", 90, "e"),
                                  ("risk", "Riesgo", 90, "center"), ("pkg", "Paquete", 260, "w"), ("desc", "Qué hace", 420, "w")],
                             check=True, height=16)
        self.tree.on_check = self._upd
        self.tree.pack(fill="both", expand=True)

        # OneDrive
        self.od_lbl = ctk.CTkLabel(t2, text="Detectando...", text_color=TEXT, justify="left", anchor="w", font=(FONT, 13))
        self.od_lbl.pack(fill="x", padx=12, pady=12)
        ob = ctk.CTkFrame(t2, fg_color="transparent")
        ob.pack(fill="x", padx=12)
        btn(ob, "Actualizar", self.load_onedrive).pack(side="left")
        btn(ob, "Sólo desvincular (cerrar y quitar del inicio)", self.od_unlink, "warn").pack(side="left", padx=6)
        btn(ob, "Desinstalar OneDrive", self.od_uninstall, "danger").pack(side="left", padx=6)

        # Ajustes
        self.tw_frame = ctk.CTkScrollableFrame(t3, fg_color=PANEL)
        self.tw_frame.pack(fill="both", expand=True)
        self.load_tweaks()
        self.load_onedrive()

    def load(self):
        import bloatware

        def job(p, c):
            return bloatware.list_bloatware(p)
        self.app.run_task(job, self.fill, "Detectando apps preinstaladas...")

    def fill(self, apps):
        self.tree.clear()
        for a in apps:
            self.tree.add([a.display, a.category, human_size(a.size + a.data_size) if (a.size + a.data_size) else "—",
                           RISK_LABELS.get(a.risk, a.risk), a.name, a.desc], a, {"size": a.size + a.data_size},
                          tags=(risk_tag(a.risk),))
        self._upd()

    def _upd(self):
        objs = self.tree.checked_objs()
        self.tot.configure(text=f"{len(objs)} marcadas · {human_size(sum(a.size + a.data_size for a in objs))}")

    def remove(self):
        import bloatware
        objs = self.tree.checked_objs()
        if not objs:
            return
        danger = any(a.risk == "avanzado" for a in objs)
        ok, rp = ConfirmDialog.ask(self.app, "Eliminar apps preinstaladas",
                                   "Se desinstalan para todos los usuarios. Las apps se pueden reinstalar desde la "
                                   "Microsoft Store, pero algunas (rojas) son difíciles de recuperar.",
                                   [(f"{a.display} ({RISK_LABELS.get(a.risk)})", a.size + a.data_size) for a in objs],
                                   sum(a.size + a.data_size for a in objs), two_step=True, danger=danger,
                                   restore_point_option=True)
        if not ok:
            return
        prov = self.prov.get()

        def go():
            def job(p, c):
                out = []
                for i, a in enumerate(objs):
                    if c.is_set():
                        break
                    p(f"Quitando {a.display}...", i / len(objs))
                    out.append((a, *bloatware.remove_app(a, prov)))
                add_history("Bloatware", f"{sum(1 for _a, ok, _m in out if ok)} apps eliminadas",
                            sum(a.size for a, ok, _m in out if ok))
                return out

            def done(out):
                lines = [f"{'OK   ' if ok else 'ERROR'} {a.display}: {m}" for a, ok, m in out]
                TextDialog(self.app, "Resultado", "\n".join(lines))
                self.load()
            self.app.run_task(job, done, "Eliminando bloatware...")
        self.app.ensure_restore_point(rp, go)

    def load_onedrive(self):
        import bloatware

        def job(p, c):
            return bloatware.onedrive_info()

        def done(i):
            if not i["installed"]:
                self.od_lbl.configure(text="OneDrive no está instalado.")
                return
            self.od_lbl.configure(text=f"OneDrive instalado ({human_size(i['size'])})\n"
                                       f"Cuenta vinculada: {'sí' if i['linked'] else 'no'}\n"
                                       f"Arranca con Windows: {'sí' if i['autostart'] else 'no'}\n\n"
                                       "Desvincular: lo cierra y evita que arranque; tus archivos quedan.\n"
                                       "Desinstalar: quita el programa; la carpeta OneDrive con tus archivos NO se borra.")
        threading.Thread(target=lambda: self.app.ui(done, job(None, None)), daemon=True).start()

    def od_unlink(self):
        import bloatware
        messagebox.showinfo(APP_NAME, bloatware.onedrive_unlink())
        self.load_onedrive()

    def od_uninstall(self):
        import bloatware
        if ConfirmDialog.ask(self.app, "Desinstalar OneDrive", "Si usás OneDrive para respaldos, primero verificá "
                             "que tus archivos estén sincronizados.", two_step=True, danger=True)[0]:
            self.app.run_task(lambda p, c: bloatware.onedrive_uninstall(),
                              lambda m: (messagebox.showinfo(APP_NAME, m), self.load_onedrive()), "Desinstalando OneDrive...")

    def load_tweaks(self):
        import bloatware
        for w in self.tw_frame.winfo_children():
            w.destroy()
        for t in bloatware.list_tweaks():
            row = ctk.CTkFrame(self.tw_frame, fg_color=PANEL2, corner_radius=8)
            row.pack(fill="x", pady=4, padx=4)
            applied = bloatware.tweak_applied(t)
            ctk.CTkFrame(row, width=6, height=10, fg_color=RISK_COLORS.get(t["risk"], MUTED)).pack(side="left", fill="y", padx=(6, 10), pady=8)
            col = ctk.CTkFrame(row, fg_color="transparent")
            col.pack(side="left", fill="x", expand=True, pady=6)
            ctk.CTkLabel(col, text=t["name"] + ("   (aplicado)" if applied else ""), font=(FONT, 13, "bold"),
                         text_color=GREEN if applied else TEXT, anchor="w").pack(fill="x")
            ctk.CTkLabel(col, text=t["desc"], text_color=MUTED, anchor="w", justify="left", wraplength=820).pack(fill="x")
            btn(row, "Revertir", lambda tt=t: self._tweak(tt, False), width=90).pack(side="right", padx=6)
            btn(row, "Aplicar", lambda tt=t: self._tweak(tt, True), "primary", width=90).pack(side="right", padx=6)

    def _tweak(self, t, apply):
        import bloatware
        ok, msg = bloatware.apply_tweak(t) if apply else bloatware.revert_tweak(t)
        if ok:
            add_history("Ajuste", ("Aplicado: " if apply else "Revertido: ") + t["name"])
        messagebox.showinfo(APP_NAME, msg + ("\nAlgunos cambios requieren cerrar sesión." if ok and apply else ""))
        self.load_tweaks()


# ==========================================================================
# PROCESOS E INICIO
# ==========================================================================
class ProcessesPage(ctk.CTkFrame):
    def __init__(self, master, app: App):
        super().__init__(master, fg_color=BG)
        self.app = app
        self.monitor = None
        self.auto = tk.BooleanVar(value=True)
        self.visible = False
        self._refreshing = False
        page_title(self, "Procesos e inicio automático", "Procesos en tiempo real con su propósito, firma digital "
                   "y señales de riesgo. Los procesos críticos del sistema están bloqueados.")
        tabs = ctk.CTkTabview(self, fg_color=PANEL, segmented_button_selected_color=ACCENT)
        tabs.pack(fill="both", expand=True, padx=16, pady=(8, 16))
        t1, t2 = tabs.add("Procesos"), tabs.add("Inicio automático")
        tb = ctk.CTkFrame(t1, fg_color="transparent")
        tb.pack(fill="x", pady=4)
        ctk.CTkCheckBox(tb, text="Actualizar cada 2 s", variable=self.auto, text_color=TEXT).pack(side="left")
        self.kind = ctk.CTkSegmentedButton(tb, values=["Todos", "Aplicación", "Segundo plano", "Servicio", "Sistema", "Sospechoso"],
                                           command=lambda v: self.refresh(force=True), selected_color=ACCENT)
        self.kind.set("Todos")
        self.kind.pack(side="left", padx=10)
        self.search = ctk.CTkEntry(tb, placeholder_text="Filtrar...", width=160)
        self.search.pack(side="left")
        self.summary = ctk.CTkLabel(t1, text="", text_color=MUTED, anchor="w")
        self.summary.pack(fill="x", pady=(0, 4))
        self.tree = DataTree(t1, [("name", "Proceso", 190, "w"), ("pid", "PID", 60, "e"), ("cpu", "CPU %", 65, "e"),
                                  ("ram", "RAM", 85, "e"), ("disk", "Disco/s", 85, "e"), ("net", "Conex.", 55, "e"),
                                  ("kind", "Tipo", 110, "w"), ("sig", "Firma", 170, "w"), ("desc", "Descripción", 260, "w"),
                                  ("path", "Ruta", 380, "w")], check=True, height=18,
                             on_double=lambda o: self.details())
        self.tree.pack(fill="both", expand=True)
        self.tree._sort = ("cpu", True)
        bb = ctk.CTkFrame(t1, fg_color="transparent")
        bb.pack(fill="x", pady=6)
        btn(bb, "Finalizar marcados", lambda: self.kill(False), "danger").pack(side="left")
        btn(bb, "Finalizar árbol", lambda: self.kill(True), "danger").pack(side="left", padx=6)
        btn(bb, "Detalles / quién lo inició", self.details).pack(side="left", padx=6)
        btn(bb, "Abrir ubicación", lambda: [open_in_explorer(o.exe) for o in self.tree.selected_objs()[:1]]).pack(side="left")
        btn(bb, "Escanear con Defender", self.defender).pack(side="left", padx=6)

        # Inicio
        sb = ctk.CTkFrame(t2, fg_color="transparent")
        sb.pack(fill="x", pady=4)
        btn(sb, "Cargar", self.load_startup, "primary").pack(side="left")
        btn(sb, "Deshabilitar", lambda: self.startup_set(False), "warn").pack(side="left", padx=6)
        btn(sb, "Habilitar", lambda: self.startup_set(True)).pack(side="left")
        btn(sb, "Eliminar entrada", self.startup_delete, "danger").pack(side="left", padx=6)
        self.st_tree = DataTree(t2, [("name", "Nombre", 220, "w"), ("state", "Estado", 110, "center"),
                                     ("loc", "Ubicación", 220, "w"), ("cmd", "Comando", 600, "w")], check=True, height=18)
        self.st_tree.pack(fill="both", expand=True)

    def on_show(self):
        self.visible = True
        if self.monitor is None:
            import processes
            self.monitor = processes.ProcessMonitor()
        self.refresh(force=True)

    def on_hide(self):
        self.visible = False

    def refresh(self, force=False):
        if not self.visible or self._refreshing:
            return
        if not force and not self.auto.get():
            self.after(2000, self.refresh)
            return
        self._refreshing = True

        def work():
            try:
                snap = self.monitor.snapshot()
            except Exception:  # noqa: BLE001
                log.exception("snapshot")
                snap = []
            self.app.ui(self._apply, snap)
        threading.Thread(target=work, daemon=True).start()

    def _apply(self, snap):
        self._refreshing = False
        kind = self.kind.get()
        q = self.search.get().lower().strip()
        seen = set()
        sel = set(self.tree.tree.selection())
        tot_cpu = sum(p.cpu for p in snap)
        tot_ram = sum(p.ram for p in snap)
        for p in snap:
            if kind != "Todos" and p.kind != kind:
                continue
            if q and q not in p.name.lower() and q not in p.exe.lower():
                continue
            iid = str(p.pid)
            seen.add(iid)
            sig = (p.signer or p.signed) if p.signed == "Valid" else (p.signed or "verificando..." if p.exe else "")
            vals = [p.name, p.pid, f"{p.cpu:.1f}", human_size(p.ram), human_size(p.disk_rate) if p.disk_rate > 1024 else "",
                    p.conns or "", p.kind + (" (crítico)" if p.critical else ""), sig,
                    p.desc or ("; ".join(p.flags) if p.flags else ""), p.exe]
            sort = {"pid": p.pid, "cpu": p.cpu, "ram": p.ram, "disk": p.disk_rate, "net": p.conns}
            tag = ("red",) if p.kind == "Sospechoso" else ("muted",) if p.kind == "Sistema" else ()
            if self.tree.tree.exists(iid):
                self.tree.objs[iid] = p
                self.tree.update_row(iid, vals, sort, tag)
            else:
                self.tree.add(vals, p, sort, tags=tag, iid=iid)
        for iid in list(self.tree.tree.get_children()):
            if iid not in seen:
                self.tree.tree.delete(iid)
                self.tree.objs.pop(iid, None)
                self.tree.checked.discard(iid)
        self.tree._apply_sort()
        self.tree.tree.selection_set([i for i in sel if self.tree.tree.exists(i)])
        top_cpu = max(snap, key=lambda p: p.cpu, default=None)
        top_ram = max(snap, key=lambda p: p.ram, default=None)
        top_disk = max(snap, key=lambda p: p.disk_rate, default=None)
        self.summary.configure(text=f"{len(snap)} procesos · CPU {tot_cpu:.0f}% · RAM {human_size(tot_ram)}   |   "
                                    f"Top CPU: {top_cpu.name if top_cpu else '-'} · Top RAM: {top_ram.name if top_ram else '-'}"
                                    f" · Top disco: {top_disk.name if top_disk and top_disk.disk_rate else '-'}")
        if self.visible:
            self.after(2000, self.refresh)

    def kill(self, tree):
        import processes
        objs = self.tree.checked_objs() or self.tree.selected_objs()
        if not objs:
            return
        crit = [p for p in objs if p.critical]
        if crit:
            messagebox.showerror(APP_NAME, "Procesos críticos (bloqueados): " + ", ".join(p.name for p in crit))
            objs = [p for p in objs if not p.critical]
            if not objs:
                return
        if not messagebox.askyesno(APP_NAME, "¿Finalizar?\n\n" + "\n".join(f"{p.name} (PID {p.pid})" for p in objs[:20])
                                   + "\n\nSe pierden los datos sin guardar de esos programas."):
            return
        msgs = [processes.kill_process(p.pid, tree)[1] for p in objs]
        messagebox.showinfo(APP_NAME, "\n".join(msgs[:20]))
        self.refresh(force=True)

    def details(self):
        objs = self.tree.selected_objs()
        if not objs:
            return
        p = objs[0]
        txt = (f"Proceso: {p.name}  (PID {p.pid})\nTipo: {p.kind}{' · CRÍTICO' if p.critical else ''}\n"
               f"Ejecutable: {p.exe}\nLínea de comandos: {p.cmdline}\nIniciado por: {p.parent} (PID {p.parent_pid})\n"
               f"Usuario: {p.user}\nIniciado: {time.strftime('%d/%m/%Y %H:%M', time.localtime(p.started)) if p.started else '-'}\n"
               f"Firma: {p.signed} {p.signer}\nCPU: {p.cpu:.1f}%   RAM: {human_size(p.ram)}   Disco: {human_size(p.disk_rate)}/s   "
               f"Conexiones: {p.conns}\n\nDescripción: {p.desc or 'desconocido'}\n\n"
               + ("Señales de riesgo:\n" + "\n".join(f"  - {f}" for f in p.flags) if p.flags else "Sin señales de riesgo."))
        TextDialog(self.app, p.name, txt)

    def defender(self):
        import security
        objs = self.tree.selected_objs()
        if not objs or not objs[0].exe:
            return
        exe = objs[0].exe
        self.app.run_task(lambda pr, c: security.defender_scan_file(exe),
                          lambda r: messagebox.showinfo(APP_NAME, f"{exe}\n\n{r[0].upper()}: {r[1]}"),
                          "Escaneando con Microsoft Defender...")

    def load_startup(self):
        import processes
        self.app.run_task(lambda p, c: processes.list_startup(), self._fill_startup, "Leyendo inicio automático...")

    def _fill_startup(self, entries):
        self.st_tree.clear()
        for e in entries:
            self.st_tree.add([e.name, "Habilitado" if e.enabled else "Deshabilitado", e.location, e.command], e,
                             tags=() if e.enabled else ("muted",))

    def startup_set(self, enabled):
        import processes
        objs = self.st_tree.checked_objs() or self.st_tree.selected_objs()
        msgs = [f"{e.name}: {processes.set_startup_enabled(e, enabled)[1]}" for e in objs]
        if msgs:
            add_history("Inicio", ("Habilitados: " if enabled else "Deshabilitados: ") + ", ".join(e.name for e in objs))
            messagebox.showinfo(APP_NAME, "\n".join(msgs))
            self.load_startup()

    def startup_delete(self):
        import processes
        objs = self.st_tree.checked_objs() or self.st_tree.selected_objs()
        if objs and messagebox.askyesno(APP_NAME, "¿Eliminar estas entradas de inicio? (se respaldan)\n\n" +
                                        "\n".join(e.name for e in objs)):
            msgs = [f"{e.name}: {processes.delete_startup(e)[1]}" for e in objs]
            messagebox.showinfo(APP_NAME, "\n".join(msgs))
            self.load_startup()


# ==========================================================================
# SERVICIOS
# ==========================================================================
class ServicesPage(ctk.CTkFrame):
    def __init__(self, master, app: App):
        super().__init__(master, fg_color=BG)
        self.app = app
        self.svcs = []
        page_title(self, "Servicios de Windows", "Clasificados por riesgo. Los esenciales y peligrosos no se pueden "
                   "deshabilitar desde acá. Cada perfil guarda el estado anterior para revertir.")
        tb = toolbar(self)
        btn(tb, "Cargar", self.load, "primary").pack(side="left")
        self.cat = ctk.CTkSegmentedButton(tb, values=["Todos", "Seguro desactivar", "Opcional", "De terceros", "Huérfano",
                                                      "Esencial", "Peligroso", "Sistema (no catalogado)"],
                                          command=lambda v: self.fill(), selected_color=ACCENT)
        self.cat.set("Todos")
        self.cat.pack(side="left", padx=8)
        self.running_only = tk.BooleanVar(value=False)
        ctk.CTkCheckBox(tb, text="Sólo en ejecución", variable=self.running_only, command=self.fill, text_color=TEXT).pack(side="left")
        pw = tk.PanedWindow(self, orient="vertical", bg=BG, sashwidth=6, bd=0)
        pw.pack(fill="both", expand=True, padx=16)
        top = ctk.CTkFrame(pw, fg_color=PANEL)
        self.tree = DataTree(top, [("name", "Servicio", 170, "w"), ("disp", "Nombre visible", 260, "w"),
                                   ("status", "Estado", 100, "center"), ("start", "Inicio", 110, "center"),
                                   ("cat", "Clasificación", 150, "w"), ("ram", "RAM", 80, "e"), ("desc", "Para qué sirve", 520, "w")],
                             check=True, height=14)
        self.tree.pack(fill="both", expand=True)
        pw.add(top, minsize=260)
        bottom = ctk.CTkFrame(pw, fg_color=PANEL)
        ctk.CTkLabel(bottom, text="Sugerencias automáticas", font=(FONT, 13, "bold"), text_color=TEXT, anchor="w").pack(fill="x", padx=8, pady=4)
        self.sug = DataTree(bottom, [("svc", "Servicio", 220, "w"), ("act", "Acción", 100, "center"),
                                     ("text", "Motivo", 800, "w")], check=True, height=6)
        self.sug.pack(fill="both", expand=True)
        pw.add(bottom, minsize=150)
        bb = ctk.CTkFrame(self, fg_color="transparent")
        bb.pack(fill="x", padx=16, pady=10)
        for label, val in (("Automático", "auto"), ("Manual", "manual"), ("Deshabilitado", "disabled")):
            btn(bb, label, lambda v=val: self.set_start(v), "warn" if val == "disabled" else "normal").pack(side="left", padx=2)
        btn(bb, "Iniciar", lambda: self.action("start")).pack(side="left", padx=(14, 2))
        btn(bb, "Detener", lambda: self.action("stop")).pack(side="left", padx=2)
        btn(bb, "Reiniciar", lambda: self.action("restart")).pack(side="left", padx=2)
        btn(bb, "Aplicar sugerencias marcadas", self.apply_suggestions, "primary").pack(side="left", padx=14)
        self.profile = ctk.CTkComboBox(bb, values=["Máximo rendimiento", "Equilibrado", "Máximo ahorro de recursos"], width=220)
        self.profile.set("Equilibrado")
        btn(bb, "Revertir último perfil", self.revert).pack(side="right", padx=2)
        btn(bb, "Aplicar perfil", self.apply_profile, "primary").pack(side="right", padx=2)
        self.profile.pack(side="right", padx=4)

    def on_show(self):
        if not self.svcs:
            self.load()

    def load(self):
        import services
        self.app.run_task(lambda p, c: (lambda s: (s, services.suggestions(s)))(services.list_services()),
                          self._loaded, "Leyendo servicios...")

    def _loaded(self, res):
        self.svcs, sugs = res
        self.fill()
        self.sug.clear()
        for x in sugs:
            self.sug.add([x["service"].display, {"disabled": "Deshabilitar", "manual": "Manual", "eliminar": "Eliminar"}[x["action"]],
                          x["text"]], x, {"svc": x["service"].display}, checked=x["action"] in ("disabled",),
                         tags=("green",) if x["action"] == "disabled" else ("yellow",))

    def fill(self):
        import services as sv
        cat = self.cat.get()
        self.tree.clear()
        for s in self.svcs:
            label = sv.CATEGORY_LABELS.get(s.category, s.category)
            if cat != "Todos" and label != cat:
                continue
            if self.running_only.get() and s.status != "running":
                continue
            tag = {"seguro": "green", "opcional": "yellow", "peligroso": "red", "esencial": "red", "huerfano": "yellow",
                   "sistema": "muted"}.get(s.category, "")
            ram = s.ram // max(1, s.shared) if s.ram else 0
            self.tree.add([s.name, s.display, sv.STATUS_LABELS.get(s.status, s.status),
                           sv.START_LABELS.get(s.start_type, s.start_type), label,
                           (human_size(ram) + (" *" if s.shared > 1 else "")) if ram else "",
                           (s.note + (f"  ·  Desactivar si: {s.cond}" if s.cond else ""))[:400]], s, {"ram": ram},
                          tags=(tag,) if tag else ())

    def _targets(self):
        return self.tree.checked_objs() or self.tree.selected_objs()

    def set_start(self, val):
        import services as sv
        objs = self._targets()
        if not objs:
            return
        blocked = [s for s in objs if s.category in ("esencial", "peligroso") and val == "disabled"]
        if blocked:
            messagebox.showerror(APP_NAME, "No se deshabilitan servicios esenciales/peligrosos:\n" +
                                 "\n".join(f"{s.display}: {s.cond or s.note}" for s in blocked))
            objs = [s for s in objs if s not in blocked]
        if not objs:
            return
        unknown = [s for s in objs if s.category in ("sistema",) and val == "disabled"]
        if unknown and not messagebox.askyesno(APP_NAME, "Hay servicios de Windows no catalogados. Deshabilitarlos "
                                               "puede romper funciones. ¿Continuar?"):
            return
        if not messagebox.askyesno(APP_NAME, f"Cambiar el inicio a '{val}':\n\n" + "\n".join(s.display for s in objs[:25])):
            return
        msgs = []
        for s in objs:
            ok, m = sv.set_start_type(s.name, val)
            msgs.append(f"{'OK' if ok else 'ERROR'} {s.display} {'' if ok else m}")
        add_history("Servicios", f"Inicio -> {val}: " + ", ".join(s.name for s in objs))
        messagebox.showinfo(APP_NAME, "\n".join(msgs[:30]))
        self.load()

    def action(self, what):
        import services as sv
        objs = self._targets()
        if not objs:
            return
        if what == "stop":
            crit = [s for s in objs if s.category == "esencial"]
            if crit:
                messagebox.showerror(APP_NAME, "No se detienen servicios esenciales: " + ", ".join(s.display for s in crit))
                objs = [s for s in objs if s not in crit]
        fn = {"start": sv.start_service, "stop": sv.stop_service, "restart": sv.restart_service}[what]

        def job(p, c):
            return [(s, *fn(s.name)) for s in objs]
        self.app.run_task(job, lambda r: (messagebox.showinfo(APP_NAME, "\n".join(
            f"{'OK' if ok else 'ERROR'} {s.display}: {m[:120]}" for s, ok, m in r)), self.load()), "Aplicando...")

    def apply_suggestions(self):
        import services as sv
        sel = self.sug.checked_objs()
        if not sel:
            return
        ok, _ = ConfirmDialog.ask(self.app, "Aplicar sugerencias", "Se cambian estos servicios (se pueden volver a "
                                  "activar desde esta misma pantalla).",
                                  [(f"{x['service'].display} → {x['action']}", 0) for x in sel])
        if not ok:
            return

        def job(p, c):
            out = []
            for x in sel:
                s = x["service"]
                if x["action"] == "eliminar":
                    out.append((s.display, *sv.delete_orphan_service(s.name)))
                else:
                    r = sv.set_start_type(s.name, x["action"])
                    if r[0] and x["action"] == "disabled":
                        sv.stop_service(s.name)
                    out.append((s.display, *r))
            add_history("Servicios", f"Sugerencias aplicadas: {len(out)}")
            return out
        self.app.run_task(job, lambda r: (messagebox.showinfo(APP_NAME, "\n".join(
            f"{'OK' if ok else 'ERROR'} {n}" for n, ok, _m in r)), self.load()), "Aplicando sugerencias...")

    def apply_profile(self):
        import services as sv
        key = {"Máximo rendimiento": "max_rendimiento", "Equilibrado": "equilibrado",
               "Máximo ahorro de recursos": "ahorro"}[self.profile.get()]
        changes = []
        for s in self.svcs:
            tgt = (s.profiles or {}).get(key)
            if tgt and sv.START_MAP.get(s.start_type) != sv.START_MAP.get(tgt) and s.category not in ("esencial", "peligroso"):
                changes.append((f"{s.display}: {sv.START_LABELS.get(s.start_type, s.start_type)} → {tgt}", 0))
        if not changes:
            messagebox.showinfo(APP_NAME, "El perfil ya está aplicado (o no hay servicios cargados).")
            return
        ok, rp = ConfirmDialog.ask(self.app, f"Perfil: {self.profile.get()}", "Se guardará el estado actual para "
                                   "poder revertir con un clic.", changes, restore_point_option=True)
        if not ok:
            return

        def go():
            self.app.run_task(lambda p, c: sv.apply_profile(key, self.svcs, lambda t: p(t, None)),
                              lambda r: (add_history("Perfil de servicios", self.profile.get()),
                                         messagebox.showinfo(APP_NAME, f"Cambios aplicados: {r['applied']} de {len(r['changes'])}"),
                                         self.load()), "Aplicando perfil...")
        self.app.ensure_restore_point(rp, go)

    def revert(self):
        import services as sv
        n, msg = sv.revert_last_profile()
        messagebox.showinfo(APP_NAME, msg)
        self.load()


# ==========================================================================
# SEGURIDAD
# ==========================================================================
class SecurityPage(ctk.CTkFrame):
    def __init__(self, master, app: App):
        super().__init__(master, fg_color=BG)
        self.app = app
        self.findings = []
        page_title(self, "Análisis de seguridad", "Revisión básica complementaria: no reemplaza a un antivirus. "
                   "Para confirmar un hallazgo, usá 'Escanear con Defender'.")
        tabs = ctk.CTkTabview(self, fg_color=PANEL, segmented_button_selected_color=ACCENT)
        tabs.pack(fill="both", expand=True, padx=16, pady=(8, 16))
        t1, t2 = tabs.add("Procesos y archivos"), tabs.add("Extensiones de navegador")
        tb = ctk.CTkFrame(t1, fg_color="transparent")
        tb.pack(fill="x", pady=4)
        btn(tb, "Escanear", self.scan, "primary").pack(side="left")
        btn(tb, "Escanear seleccionado con Defender", self.defender).pack(side="left", padx=6)
        btn(tb, "Escaneo rápido de Defender", self.quick).pack(side="left")
        btn(tb, "Enviar a cuarentena", self.quarantine, "danger").pack(side="left", padx=6)
        btn(tb, "Importar hashes...", self.import_hashes).pack(side="right")
        btn(tb, "Exportar reporte", self.report).pack(side="right", padx=6)
        self.tree = DataTree(t1, [("sev", "Severidad", 80, "center"), ("kind", "Tipo", 80, "w"), ("path", "Ruta", 460, "w"),
                                  ("reason", "Motivo", 420, "w"), ("extra", "Extra", 250, "w")], check=True, height=18,
                             on_double=lambda o: o and open_in_explorer(o[0].path))
        self.tree.pack(fill="both", expand=True)
        eb = ctk.CTkFrame(t2, fg_color="transparent")
        eb.pack(fill="x", pady=4)
        btn(eb, "Listar extensiones", self.extensions, "primary").pack(side="left")
        ctk.CTkLabel(eb, text="Para quitar una extensión, hacelo desde el propio navegador (así se desregistra bien).",
                     text_color=MUTED).pack(side="left", padx=10)
        self.ext = DataTree(t2, [("browser", "Navegador", 120, "w"), ("name", "Extensión", 240, "w"), ("ver", "Versión", 80, "w"),
                                 ("inst", "Instalada", 90, "center"), ("on", "Activa", 60, "center"),
                                 ("flags", "Observaciones", 420, "w"), ("id", "ID", 260, "w")], height=18,
                            on_double=lambda o: o and open_in_explorer(o[0].path))
        self.ext.pack(fill="both", expand=True)

    def scan(self):
        import security

        def job(p, c):
            p("Revisando procesos...", None)
            out = security.scan_processes()
            out += security.scan_risky_files(lambda t: p(t, None), c)
            return out
        self.app.run_task(job, self._show, "Análisis de seguridad...")

    def _show(self, findings):
        self.findings = findings
        self.tree.clear()
        order = {"alta": 0, "media": 1, "baja": 2}
        for f in findings:
            self.tree.add([f.severity.upper(), f.kind, f.path, f.reason, f.extra], f, {"sev": order[f.severity]},
                          tags=({"alta": "red", "media": "yellow", "baja": "muted"}[f.severity],))
        high = sum(1 for f in findings if f.severity == "alta")
        add_history("Seguridad", f"{len(findings)} hallazgos ({high} altos)")
        if not findings:
            messagebox.showinfo(APP_NAME, "Sin hallazgos.")

    def defender(self):
        import security
        objs = self.tree.selected_objs()
        if not objs:
            return
        path = objs[0].path
        self.app.run_task(lambda p, c: security.defender_scan_file(path),
                          lambda r: messagebox.showinfo(APP_NAME, f"{path}\n\n{r[0].upper()}\n{r[1]}"), "Defender...")

    def quick(self):
        import security
        self.app.run_task(lambda p, c: security.defender_quick_scan(),
                          lambda r: TextDialog(self.app, "Defender", f"{r[0].upper()}\n\n{r[1]}"), "Escaneo rápido de Defender...")

    def quarantine(self):
        objs = [f for f in self.tree.checked_objs() if f.kind == "archivo"]
        if not objs:
            return
        if ConfirmDialog.ask(self.app, "Cuarentena", "Los archivos se mueven a la cuarentena de Disk Hunter.",
                             [(f.path, f.size) for f in objs], sum(f.size for f in objs), two_step=True)[0]:
            q = cleaner.Quarantine()
            b = q.new_batch("Seguridad")
            n = sum(1 for f in objs if q.move(f.path, b))
            messagebox.showinfo(APP_NAME, f"{n} archivos en cuarentena.")

    def import_hashes(self):
        import security
        f = filedialog.askopenfilename(filetypes=[("Texto/CSV", "*.txt *.csv"), ("Todos", "*.*")])
        if f:
            n = security.import_hashes(f)
            messagebox.showinfo(APP_NAME, f"{n} hashes nuevos importados.")

    def report(self):
        import diagnostics
        lines = [f"[{f.severity.upper()}] {f.kind}: {f.path}\n    {f.reason} {f.extra}" for f in self.findings]
        path = diagnostics.generate_text_report("Reporte de seguridad", lines or ["Sin hallazgos."])
        os.startfile(path)  # type: ignore[attr-defined]

    def extensions(self):
        import security
        self.app.run_task(lambda p, c: security.list_browser_extensions(), self._exts, "Leyendo extensiones...")

    def _exts(self, exts):
        self.ext.clear()
        for e in exts:
            self.ext.add([e.browser + " · " + e.profile, e.name, e.version, fmt_date(e.installed),
                          "sí" if e.enabled else "no", "; ".join(e.flags), e.ext_id], e, {"inst": e.installed or 0},
                         tags=("yellow",) if e.flags else ())


# ==========================================================================
# HISTORIAL Y CUARENTENA
# ==========================================================================
class HistoryPage(ctk.CTkFrame):
    def __init__(self, master, app: App):
        super().__init__(master, fg_color=BG)
        self.app = app
        page_title(self, "Historial y cuarentena", "Todo lo que se hizo, y lo que se puede deshacer.")
        tabs = ctk.CTkTabview(self, fg_color=PANEL, segmented_button_selected_color=ACCENT)
        tabs.pack(fill="both", expand=True, padx=16, pady=(8, 16))
        t1, t2 = tabs.add("Cuarentena"), tabs.add("Historial")
        qb = ctk.CTkFrame(t1, fg_color="transparent")
        qb.pack(fill="x", pady=4)
        btn(qb, "Restaurar lote", self.restore, "primary").pack(side="left")
        btn(qb, "Vaciar lote (libera espacio)", self.purge, "danger").pack(side="left", padx=6)
        btn(qb, "Vaciar toda la cuarentena", self.purge_all, "danger").pack(side="left")
        self.qinfo = ctk.CTkLabel(qb, text="", text_color=ACCENT, font=(FONT, 13, "bold"))
        self.qinfo.pack(side="right")
        self.qtree = DataTree(t1, [("date", "Fecha", 150, "w"), ("desc", "Origen", 250, "w"), ("n", "Elementos", 90, "e"),
                                   ("size", "Tamaño", 100, "e"), ("items", "Contenido", 600, "w")], height=16)
        self.qtree.pack(fill="both", expand=True)
        hb = ctk.CTkFrame(t2, fg_color="transparent")
        hb.pack(fill="x", pady=4)
        btn(hb, "Abrir carpeta de reportes", lambda: open_in_explorer(str(data_dir() / "reports"))).pack(side="left")
        btn(hb, "Abrir log", lambda: os.startfile(str(data_dir() / "logs" / "diskhunter.log"))).pack(side="left", padx=6)
        self.htree = DataTree(t2, [("date", "Fecha", 150, "w"), ("type", "Tipo", 180, "w"), ("sum", "Resumen", 520, "w"),
                                   ("freed", "Liberado", 100, "e")], height=18,
                              on_double=lambda o: o and TextDialog(self.app, "Detalle", _pretty(o[0])))
        self.htree.pack(fill="both", expand=True)

    def on_show(self):
        self.load()

    def load(self):
        q = cleaner.Quarantine()
        self.qtree.clear()
        bs = q.batches()
        for b in reversed(bs):
            self.qtree.add([b["fecha"], b["desc"], len(b["items"]), human_size(b["size"]),
                            ", ".join(os.path.basename(i["orig"]) for i in b["items"][:8])], b, {"size": b["size"]})
        self.qinfo.configure(text=f"Cuarentena: {human_size(sum(b['size'] for b in bs))}")
        self.htree.clear()
        for h in reversed(get_history()):
            self.htree.add([h["fecha"], h["tipo"], h["resumen"], human_size(h["liberado"]) if h["liberado"] else ""], h,
                           {"freed": h["liberado"]})

    def restore(self):
        objs = self.qtree.selected_objs()
        if not objs:
            return
        b = objs[0]
        if messagebox.askyesno(APP_NAME, f"¿Restaurar {len(b['items'])} elementos a su ubicación original?"):
            ok, bad = cleaner.Quarantine().restore(b["id"])
            add_history("Restauración", f"Lote {b['desc']}: {ok} restaurados, {bad} fallidos")
            messagebox.showinfo(APP_NAME, f"Restaurados: {ok}\nNo se pudieron restaurar: {bad}")
            self.load()

    def purge(self):
        objs = self.qtree.selected_objs()
        if objs and messagebox.askyesno(APP_NAME, "Esto borra definitivamente el lote. ¿Continuar?"):
            n = cleaner.Quarantine().purge(objs[0]["id"])
            add_history("Cuarentena vaciada", objs[0]["desc"], n)
            messagebox.showinfo(APP_NAME, f"Liberado: {human_size(n)}")
            self.load()

    def purge_all(self):
        if messagebox.askyesno(APP_NAME, "Borrar definitivamente TODA la cuarentena?"):
            self.app.run_task(lambda p, c: cleaner.Quarantine().purge(),
                              lambda n: (add_history("Cuarentena vaciada", "Todo", n),
                                         messagebox.showinfo(APP_NAME, f"Liberado: {human_size(n)}"), self.load()),
                              "Vaciando cuarentena...")


def _pretty(h):
    import json
    return json.dumps(h, ensure_ascii=False, indent=2, default=str)


# ==========================================================================
# AJUSTES
# ==========================================================================
class SettingsPage(ctk.CTkScrollableFrame):
    FIELDS = [("unused_days", "Días para considerar un programa 'sin uso'", int),
              ("large_file_mb", "Umbral de archivo grande (MB)", int),
              ("duplicate_min_mb", "Tamaño mínimo para duplicados (MB)", int),
              ("old_download_days", "Descargas antiguas: más de N días", int),
              ("log_age_days", "Logs del sistema: más de N días", int),
              ("quarantine_days", "Vaciar cuarentena automáticamente después de N días", int)]

    def __init__(self, master, app: App):
        super().__init__(master, fg_color=BG)
        self.app = app
        page_title(self, "Ajustes")
        c = Card(self, "Preferencias")
        c.pack(fill="x", padx=16, pady=12)
        s = get_settings()
        self.entries = {}
        for key, label, _t in self.FIELDS:
            row = ctk.CTkFrame(c, fg_color="transparent")
            row.pack(fill="x", padx=14, pady=4)
            ctk.CTkLabel(row, text=label, text_color=TEXT, anchor="w", width=420).pack(side="left")
            e = ctk.CTkEntry(row, width=100)
            e.insert(0, str(s[key]))
            e.pack(side="left")
            self.entries[key] = e
        self.rp = tk.BooleanVar(value=s["create_restore_point"])
        self.uq = tk.BooleanVar(value=s["use_quarantine"])
        ctk.CTkCheckBox(c, text="Crear punto de restauración antes de cambios importantes", variable=self.rp,
                        text_color=TEXT).pack(anchor="w", padx=14, pady=4)
        ctk.CTkCheckBox(c, text="Usar cuarentena (deshacer) para residuos, duplicados y descargas", variable=self.uq,
                        text_color=TEXT).pack(anchor="w", padx=14, pady=4)
        btn(c, "Guardar", self.save, "primary").pack(anchor="w", padx=14, pady=12)
        info = Card(self, "Información")
        info.pack(fill="x", padx=16, pady=(0, 16))
        ctk.CTkLabel(info, text=f"{APP_NAME} {APP_VERSION}\nDatos, reportes y respaldos: {data_dir()}\n"
                                f"Cuarentena: {known_paths()['SYSTEMDRIVE']}DiskHunter_Cuarentena\n"
                                f"Administrador: {'sí' if is_admin() else 'no'}",
                     text_color=MUTED, justify="left", anchor="w").pack(fill="x", padx=14, pady=(0, 14))
        btn(info, "Crear punto de restauración ahora", self.rp_now).pack(anchor="w", padx=14, pady=(0, 14))

    def save(self):
        s = get_settings()
        try:
            for key, _l, t in self.FIELDS:
                s[key] = t(self.entries[key].get())
        except ValueError:
            messagebox.showerror(APP_NAME, "Valores inválidos.")
            return
        s["create_restore_point"] = self.rp.get()
        s["use_quarantine"] = self.uq.get()
        save_settings(s)
        messagebox.showinfo(APP_NAME, "Ajustes guardados.")

    def rp_now(self):
        self.app.run_task(lambda p, c: cleaner.create_restore_point("Disk Hunter - manual", force=True),
                          lambda r: messagebox.showinfo(APP_NAME, r[1]), "Creando punto de restauración...", False)


def run():
    app = App()
    # Al iniciar: vacía lotes de cuarentena vencidos (en segundo plano)
    def purge_old():
        try:
            cleaner.Quarantine().purge(older_than_days=get_settings().get("quarantine_days", 7))
        except Exception:  # noqa: BLE001
            log.exception("purga automática")
    threading.Thread(target=purge_old, daemon=True).start()
    app.mainloop()
