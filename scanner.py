# -*- coding: utf-8 -*-
"""
scanner.py - Escaneo de disco: árbol de carpetas con tamaños, archivos grandes,
estadísticas por tipo y búsqueda de duplicados por hash.

Pensado para discos de cientos de GB: no guarda todos los archivos en memoria,
sólo el árbol de carpetas, los N archivos más grandes de cada carpeta y la
lista global de archivos grandes.
"""
from __future__ import annotations

import hashlib
import heapq
import os
import stat as _stat
import threading
import time
from collections import defaultdict
from dataclasses import dataclass, field

from config import DUPLICATE_EXCLUDE, FILE_TYPES, SYSTEM_FILES
from utils import FILE_ATTRIBUTE_REPARSE_POINT, expand, get_logger

TOP_FILES_PER_DIR = 25          # archivos individuales que se guardan por carpeta
LARGE_FILE_KEEP = 3000          # máximo de archivos grandes que se conservan

_EXT_TO_TYPE = {ext: t for t, exts in FILE_TYPES.items() for ext in exts}


@dataclass
class FileItem:
    path: str
    size: int
    mtime: float
    atime: float = 0.0


@dataclass
class DirNode:
    name: str
    path: str
    parent: "DirNode | None" = None
    own_size: int = 0                       # suma de archivos directos
    size: int = 0                           # total recursivo
    files: int = 0                          # cantidad recursiva de archivos
    own_files: int = 0
    mtime: float = 0.0
    children: list = field(default_factory=list)
    top_files: list = field(default_factory=list)   # FileItem más grandes de esta carpeta
    denied: bool = False                    # no se pudo leer (acceso denegado)

    def sorted_children(self):
        return sorted(self.children, key=lambda n: n.size, reverse=True)


class ScanResult:
    def __init__(self, root: DirNode):
        self.root = root
        self.index: dict[str, DirNode] = {}
        self.large_files: list[FileItem] = []
        self.by_type: dict[str, list] = defaultdict(lambda: [0, 0])   # tipo -> [bytes, cantidad]
        self.by_ext: dict[str, list] = defaultdict(lambda: [0, 0])
        self.total_files = 0
        self.total_dirs = 0
        self.denied_dirs: list[str] = []
        self.system_files: list[FileItem] = []
        self.duration = 0.0

    def node(self, path: str) -> DirNode | None:
        return self.index.get(os.path.normcase(path.rstrip("\\/")) or path)

    def size_of(self, path: str) -> int | None:
        n = self.node(path)
        return n.size if n else None

    def top_folders(self, n: int = 50, min_depth: int = 1, max_depth: int = 4) -> list[DirNode]:
        """Carpetas más pesadas (sin repetir padre e hijo con casi el mismo tamaño)."""
        out = []
        for node in self.index.values():
            depth = node.path.count(os.sep) - self.root.path.rstrip(os.sep).count(os.sep)
            if min_depth <= depth <= max_depth:
                out.append(node)
        out.sort(key=lambda x: x.size, reverse=True)
        return out[:n]


class DiskScanner:
    """Escanea una unidad o carpeta en un hilo aparte."""

    def __init__(self, root: str, large_threshold: int = 100 * 1024 * 1024,
                 progress_cb=None, cancel: threading.Event | None = None):
        self.root_path = os.path.abspath(root)
        self.large_threshold = large_threshold
        self.progress_cb = progress_cb
        self.cancel = cancel or threading.Event()

    def run(self) -> ScanResult:
        t0 = time.time()
        root = DirNode(name=self.root_path, path=self.root_path)
        res = ScanResult(root)
        res.index[os.path.normcase(self.root_path.rstrip("\\/")) or self.root_path] = root
        order: list[DirNode] = [root]
        stack: list[DirNode] = [root]
        large_heap: list = []
        bytes_seen = 0
        last_report = 0.0
        sysfiles = {s.lower() for s in SYSTEM_FILES}

        while stack:
            if self.cancel.is_set():
                break
            node = stack.pop()
            try:
                it = os.scandir(node.path)
            except PermissionError:
                node.denied = True
                res.denied_dirs.append(node.path)
                continue
            except OSError:
                node.denied = True
                continue
            local_top = []
            with it:
                for e in it:
                    try:
                        st = e.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    attrs = getattr(st, "st_file_attributes", 0)
                    if attrs & FILE_ATTRIBUTE_REPARSE_POINT or _stat.S_ISLNK(st.st_mode):
                        continue  # junctions / symlinks: no seguir (evita contar doble)
                    if _stat.S_ISDIR(st.st_mode):
                        child = DirNode(name=e.name, path=e.path, parent=node, mtime=st.st_mtime)
                        node.children.append(child)
                        res.index[os.path.normcase(e.path)] = child
                        order.append(child)
                        stack.append(child)
                        res.total_dirs += 1
                    else:
                        size = st.st_size
                        node.own_size += size
                        node.own_files += 1
                        res.total_files += 1
                        bytes_seen += size
                        ext = os.path.splitext(e.name)[1].lower()
                        t = _EXT_TO_TYPE.get(ext, "Otros")
                        bt = res.by_type[t]
                        bt[0] += size
                        bt[1] += 1
                        be = res.by_ext[ext or "(sin ext)"]
                        be[0] += size
                        be[1] += 1
                        item = None
                        if size >= self.large_threshold:
                            item = FileItem(e.path, size, st.st_mtime, st.st_atime)
                            if len(large_heap) < LARGE_FILE_KEEP:
                                heapq.heappush(large_heap, (size, e.path, item))
                            else:
                                heapq.heappushpop(large_heap, (size, e.path, item))
                        if node is root and e.name.lower() in sysfiles:
                            res.system_files.append(item or FileItem(e.path, size, st.st_mtime))
                        # Guarda los N archivos más grandes de la carpeta (para el treemap)
                        if len(local_top) < TOP_FILES_PER_DIR:
                            heapq.heappush(local_top, (size, e.name, e.path, st.st_mtime))
                        elif size > local_top[0][0]:
                            heapq.heapreplace(local_top, (size, e.name, e.path, st.st_mtime))
            node.top_files = [FileItem(p, s, m) for s, _n, p, m in sorted(local_top, reverse=True)]

            now = time.time()
            if self.progress_cb and now - last_report > 0.2:
                last_report = now
                self.progress_cb(res.total_files, bytes_seen, node.path)

        # Sumatoria de abajo hacia arriba (los hijos están después del padre en 'order')
        for node in order:
            node.size = node.own_size
            node.files = node.own_files
        for node in reversed(order):
            if node.parent is not None:
                node.parent.size += node.size
                node.parent.files += node.files

        res.large_files = [it for _s, _p, it in sorted(large_heap, key=lambda x: x[0], reverse=True)]
        res.duration = time.time() - t0
        if self.progress_cb:
            self.progress_cb(res.total_files, bytes_seen, "Terminado")
        get_logger().info("Escaneo %s: %d archivos, %d carpetas, %.1fs", self.root_path,
                          res.total_files, res.total_dirs, res.duration)
        return res


# --------------------------------------------------------------------------
# Treemap "squarified" (Bruls et al.) para la vista de mapa de calor
# --------------------------------------------------------------------------
def squarify(values: list[float], x: float, y: float, w: float, h: float) -> list[tuple]:
    """Devuelve rectángulos (x, y, w, h) para valores ya ordenados de mayor a menor."""
    total = sum(values)
    if total <= 0 or w <= 0 or h <= 0:
        return [(x, y, 0, 0) for _ in values]
    scale = (w * h) / total
    areas = [v * scale for v in values]
    rects: list[tuple] = []

    def worst(row, side):
        s = sum(row)
        if s == 0:
            return float("inf")
        return max(max(side * side * r / (s * s), (s * s) / (side * side * r)) for r in row if r > 0)

    def layout(row, x, y, w, h):
        s = sum(row)
        out = []
        if w >= h:  # columna a la izquierda
            cw = s / h if h else 0
            cy = y
            for r in row:
                rh = r / cw if cw else 0
                out.append((x, cy, cw, rh))
                cy += rh
            return out, (x + cw, y, w - cw, h)
        rh = s / w if w else 0  # fila arriba
        cx = x
        for r in row:
            rw = r / rh if rh else 0
            out.append((cx, y, rw, rh))
            cx += rw
        return out, (x, y + rh, w, h - rh)

    row: list[float] = []
    i = 0
    while i < len(areas):
        a = areas[i]
        side = min(w, h)
        if not row or worst(row + [a], side) <= worst(row, side):
            row.append(a)
            i += 1
        else:
            out, (x, y, w, h) = layout(row, x, y, w, h)
            rects.extend(out)
            row = []
    if row:
        out, _ = layout(row, x, y, w, h)
        rects.extend(out)
    return rects


# --------------------------------------------------------------------------
# Archivos duplicados (tamaño -> hash parcial -> SHA-256 completo)
# --------------------------------------------------------------------------
CHUNK = 1024 * 1024
# OFFLINE | RECALL_ON_OPEN | RECALL_ON_DATA_ACCESS
CLOUD_ONLY_ATTRS = 0x1000 | 0x40000 | 0x400000


def _partial_hash(path: str) -> str | None:
    try:
        size = os.path.getsize(path)
        h = hashlib.sha256()
        with open(path, "rb") as f:
            h.update(f.read(65536))
            if size > 131072:
                f.seek(-65536, os.SEEK_END)
                h.update(f.read(65536))
        return h.hexdigest()
    except OSError:
        return None


def sha256_file(path: str, cancel: threading.Event | None = None) -> str | None:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            while True:
                if cancel and cancel.is_set():
                    return None
                b = f.read(CHUNK)
                if not b:
                    break
                h.update(b)
        return h.hexdigest()
    except OSError:
        return None


def find_duplicates(roots: list[str], min_size: int = 1024 * 1024, progress_cb=None,
                    cancel: threading.Event | None = None) -> list[dict]:
    """
    Busca duplicados reales: agrupa por tamaño, filtra por hash parcial y
    confirma con SHA-256 completo. Devuelve grupos ordenados por espacio
    recuperable: [{"hash", "size", "files": [(ruta, mtime)], "wasted"}].
    """
    cancel = cancel or threading.Event()
    excl = [os.path.normcase(expand(p)).rstrip("\\/") for p in DUPLICATE_EXCLUDE]
    excl = [e for e in excl if len(e) > 3 and "{" not in e]   # descarta variables vacías
    by_size: dict[int, list[tuple[str, float]]] = defaultdict(list)
    seen = 0
    stack = [os.path.abspath(r) for r in roots if r and os.path.isdir(r)]
    while stack:
        if cancel.is_set():
            return []
        cur = stack.pop()
        nc = os.path.normcase(cur)
        if any(nc == e or nc.startswith(e + os.sep) for e in excl):
            continue
        try:
            with os.scandir(cur) as it:
                for e in it:
                    try:
                        st = e.stat(follow_symlinks=False)
                        if getattr(st, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT:
                            continue
                        if _stat.S_ISDIR(st.st_mode):
                            stack.append(e.path)
                        elif st.st_size >= min_size:
                            # Archivos "sólo en la nube" (OneDrive Files On-Demand): leerlos los descargaría
                            if getattr(st, "st_file_attributes", 0) & CLOUD_ONLY_ATTRS:
                                continue
                            by_size[st.st_size].append((e.path, st.st_mtime))
                            seen += 1
                    except OSError:
                        continue
        except OSError:
            continue
        if progress_cb and seen % 500 == 0:
            progress_cb(f"Listando archivos... {seen}", 0)

    candidates = [(s, files) for s, files in by_size.items() if len(files) > 1]
    total = sum(len(f) for _s, f in candidates) or 1
    done = 0
    groups = []
    for size, files in candidates:
        if cancel.is_set():
            return []
        by_partial: dict[str, list] = defaultdict(list)
        for p, m in files:
            ph = _partial_hash(p)
            done += 1
            if ph:
                by_partial[ph].append((p, m))
        if progress_cb:
            progress_cb(f"Comparando hashes... {done}/{total}", done / total)
        for plist in by_partial.values():
            if len(plist) < 2:
                continue
            by_full: dict[str, list] = defaultdict(list)
            for p, m in plist:
                fh = sha256_file(p, cancel)
                if fh:
                    by_full[fh].append((p, m))
            for fh, flist in by_full.items():
                if len(flist) > 1:
                    # El más antiguo queda primero: se sugiere conservarlo
                    flist.sort(key=lambda x: x[1])
                    groups.append({"hash": fh, "size": size, "files": flist,
                                   "wasted": size * (len(flist) - 1)})
    groups.sort(key=lambda g: g["wasted"], reverse=True)
    return groups
