# -*- coding: utf-8 -*-
"""
medir_disco.py - Escanea C:\\ con el escáner de Disk Hunter (sólo lectura) y
guarda un reporte JSON en esta carpeta: carpetas más pesadas, archivos grandes
y tamaño de la cuarentena. No borra nada.
"""
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from scanner import DiskScanner  # noqa: E402

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "reporte_disco.json")


def main():
    t0 = time.time()
    last = [0.0]

    def prog(files, size, cur):
        if time.time() - last[0] > 3:
            last[0] = time.time()
            print(f"  {files:,} archivos · {size / 1024**3:.1f} GB · {cur[:90]}", flush=True)

    res = DiskScanner("C:\\", 200 * 1024 * 1024, prog).run()
    folders = []
    for node in res.index.values():
        depth = node.path.rstrip("\\").count("\\")
        if depth <= 5 and node.size >= 300 * 1024 * 1024:
            folders.append({"path": node.path, "size": node.size, "files": node.files, "depth": depth,
                            "mtime": node.mtime, "denied": node.denied})
    folders.sort(key=lambda x: -x["size"])
    total, used, free = 0, 0, 0
    try:
        import shutil
        u = shutil.disk_usage("C:\\")
        total, used, free = u.total, u.used, u.free
    except OSError:
        pass
    data = {
        "fecha": time.strftime("%Y-%m-%d %H:%M:%S"), "segundos": round(time.time() - t0),
        "total": total, "usado": used, "libre": free, "escaneado": res.root.size,
        "archivos": res.total_files, "sin_acceso": res.denied_dirs[:200],
        "carpetas": folders[:1500],
        "grandes": [{"path": f.path, "size": f.size, "mtime": f.mtime} for f in res.large_files[:400]],
        "sistema": [{"path": f.path, "size": f.size} for f in res.system_files],
        "por_tipo": {k: v for k, v in res.by_type.items()},
    }
    with open(OUT, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False)
    print(f"\nListo en {data['segundos']} s. Reporte: {OUT}")


if __name__ == "__main__":
    main()
