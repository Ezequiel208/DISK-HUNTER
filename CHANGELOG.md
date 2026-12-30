# Historial de versiones

## 1.2.0 — 2026-12-16

Corrige un error grave de la 1.0. Al desinstalar programas cuyo nombre empieza con "Microsoft" (por ejemplo *Microsoft Update Health Tools* o *Microsoft XNA Framework*), la búsqueda de residuos tomaba como restos las carpetas generales `Microsoft` de `ProgramData` y `AppData` e intentaba mandarlas a cuarentena. Como tenían archivos en uso, el movimiento podía quedar a medias.

- Los nombres genéricos (`Microsoft`, `Windows`, `Google`, etc.) nunca cuentan como residuos, y la coincidencia de nombres es más estricta: la carpeta tiene que llamarse casi igual que el programa.
- No se puede tocar una carpeta que **contiene** algo protegido.
- Nuevas rutas protegidas: claves y credenciales del usuario (`Protect`, `Credentials`, `Vault`, `SystemCertificates`, `Crypto`), Menú Inicio, `LocalAppData\Microsoft\Windows`, `LocalAppData\Packages` y `LocalLow\Microsoft`.
- La cuarentena ya no copia y borra carpetas: si una carpeta no se puede mover entera, no se toca.

## 1.1.0 — 2026-12-16

- Carpetas huérfanas en la raíz de `C:\` y de launchers de juegos desinstalados (antes se salteaban `C:\Riot Games` y similares).
- Como máximo un punto de restauración cada 24 h. Antes se creaba uno por acción y se acumulaban varios GB.
- Nueva categoría de limpieza: *Puntos de restauración antiguos*.
- `compilar_exe.bat` elige solo un Python compatible con PyInstaller (3.11 a 3.15).

## 1.0.0 — 2026-12-16

Primera versión: análisis de disco con treemap, limpieza profunda, programas con último uso real y desinstalación con residuos, bloatware, procesos, servicios, seguridad, diagnóstico completo y cuarentena.
