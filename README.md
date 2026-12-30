# Disk Hunter

**Analizador de disco, limpiador profundo y optimizador para Windows 10 y 11.**

Disk Hunter muestra qué ocupa el disco, qué se puede borrar y cuánto riesgo tiene cada cosa. Antes de tocar nada te muestra la lista completa y te pide confirmación. Está pensado para técnicos de PC y usuarios avanzados que necesitan recuperar espacio de verdad: restos de programas desinstalados, cachés de juegos y de desarrollo, archivos de Windows Update, la instalación anterior de Windows, bloatware y más.

![Windows 10 | 11](https://img.shields.io/badge/Windows-10%20%7C%2011-0078D6)
![Python](https://img.shields.io/badge/Python-3.11%E2%80%933.15-3776AB)
![Licencia MIT](https://img.shields.io/badge/licencia-MIT-green)

> [!WARNING]
> Disk Hunter borra archivos, desinstala programas y cambia servicios de Windows. Todo pasa por una confirmación y lo que se puede deshacer va a una cuarentena. Igual, **usalo bajo tu propia responsabilidad** y leé cada lista antes de confirmar. Se distribuye sin garantía (ver [Licencia](#licencia)).

---

## Descarga

1. Andá a **[Releases](../../releases/latest)** y bajá `DiskHunter.exe`.
2. Abrilo. Pide permisos de administrador porque los necesita para limpiar Windows Update, WinSxS, drivers, servicios y apps de todos los usuarios.

No hace falta instalar Python. Es un único archivo portable de unos 12 MB.

> [!NOTE]
> Windows SmartScreen puede avisar que es una "aplicación no reconocida", porque el `.exe` no está firmado con un certificado comercial. Hacé clic en **Más información → Ejecutar de todas formas**. Cada release incluye el archivo `.sha256` para verificar que el ejecutable es el que se compiló acá: en PowerShell, `Get-FileHash .\DiskHunter.exe`.

## Qué hace

| Módulo | Qué podés hacer |
|---|---|
| **Diagnóstico completo** | Analiza todo el sistema, calcula una puntuación de 0 a 100, ordena las recomendaciones por cuánto espacio o RAM liberan y genera un reporte HTML. |
| **Optimizar ahora** | Ejecuta sólo las acciones seguras (temporales, cachés, logs, dumps, Windows Update, miniaturas) con un punto de restauración antes. El resto queda como sugerencia. |
| **Análisis de disco** | Árbol de carpetas y mapa de calor (treemap) interactivo, archivos grandes, estadísticas por tipo y duplicados reales comparados por SHA-256. |
| **Limpieza profunda** | Más de 25 categorías con vista previa ruta por ruta (ver la tabla de abajo). |
| **Programas** | Último uso real de cada programa, filtros de sin uso, pesados y PUP, desinstalación con búsqueda de residuos y detección de carpetas huérfanas. |
| **Bloatware** | Apps preinstaladas de Windows clasificadas por riesgo, OneDrive, y ajustes de publicidad, telemetría, Widgets, Copilot y Recall con botón para revertir. |
| **Procesos e inicio** | Procesos en tiempo real con firma digital y señales de riesgo, y programas de inicio automático para habilitar o deshabilitar. |
| **Servicios** | Clasificados en esencial, seguro, opcional y peligroso, con sugerencias, ahorro estimado de RAM y perfiles que se revierten con un clic. |
| **Seguridad** | Revisión heurística de ejecutables en ubicaciones de riesgo, procesos sospechosos, extensiones de navegador y escaneo con Microsoft Defender. |
| **Historial y cuarentena** | Todo lo que se hizo, y la opción de restaurar lo que se movió a cuarentena. |

### Categorías de limpieza

| Grupo | Incluye |
|---|---|
| Temporales | `%TEMP%`, `Windows\Temp` (archivos con más de 24 h) |
| Windows Update | Caché de descargas, Optimización de distribución, WinSxS con DISM (normal y `/ResetBase`) |
| Migración Win10 → Win11 | `Windows.old`, `$Windows.~BT`, `$Windows.~WS`, `$WinREAgent`, ESD, `Windows10Upgrade` |
| Instaladores | `$PatchCache$`, MSI/MSP huérfanos de `Windows\Installer`, drivers viejos del Driver Store, instaladores extraídos de NVIDIA, AMD, Intel y Realtek |
| Navegadores | Chrome, Edge, Brave, Vivaldi, Opera, Opera GX y Firefox. Sólo cachés: no toca contraseñas, cookies ni historial |
| Juegos | Cachés de shaders (DirectX, NVIDIA, AMD, Intel), Steam (también bibliotecas en otros discos), Epic, Battle.net, EA, Ubisoft, Riot, Discord, Spotify |
| Errores y logs | `MEMORY.DMP`, Minidump, CrashDumps, reportes de error de Windows, logs del sistema viejos |
| Sistema | Miniaturas, DNS, papelera, cachés de apps de la Store, puntos de restauración antiguos (conserva el más reciente) |
| Usuario | Descargas antiguas, archivo por archivo y a cuarentena |
| Archivos de sistema | Hibernación (desactivar o modo reducido), CompactOS |

### Último uso real de los programas

Para saber si un programa se usa, Disk Hunter combina tres fuentes y toma la más reciente:

1. **UserAssist**: el registro de Windows guarda cuántas veces y cuándo abriste cada programa desde el Explorador o el menú Inicio.
2. **Prefetch**: la última ejecución de cada `.exe`, sin importar cómo se abrió (necesita administrador).
3. **Último acceso** del ejecutable.

### Desinstalación con búsqueda de residuos

Primero corre el desinstalador original del programa y espera a que termine, incluso los que se copian a `%TEMP%` y cierran el proceso original, como Inno Setup. Después busca lo que quedó en Archivos de programa, ProgramData, AppData, Documentos, Menú Inicio, registro (HKCU y HKLM, 32 y 64 bits), accesos directos, tareas programadas y servicios. Cada residuo muestra su nivel de confianza y vos elegís qué borrar.

## Cómo usarlo para recuperar espacio

1. **Panel principal → Diagnóstico completo.** Mirá qué recomienda y cuánto libera cada cosa.
2. **Optimizar ahora**, para lo seguro.
3. **Limpieza profunda**, para lo grande: `Windows.old` y los restos del upgrade (suelen ser 15-30 GB), WinSxS, hibernación, puntos de restauración viejos.
4. **Programas**: filtrá "Sin uso" y "Pesados", desinstalá con búsqueda de residuos y revisá **Carpetas huérfanas**.
5. **Análisis de disco**: escaneá `C:\` para ver dónde está el resto.
6. **Historial y cuarentena → Vaciar.** Lo que va a cuarentena recién libera espacio cuando la vaciás.

Para medir el disco sin abrir la interfaz, `medir_disco.bat` (desde el código fuente) escanea `C:\` en modo de sólo lectura y guarda `reporte_disco.json`.

## Seguridad

- **Rutas protegidas**: System32, SysWOW64, WinSxS (sólo vía DISM), WindowsApps, Boot, Fonts, servicing, Defender, Recovery, EFI, las claves y credenciales del usuario (`Protect`, `Credentials`, `Vault`, certificados) y más. Cualquier intento de borrar ahí se rechaza en la capa más baja, sin importar qué parte del programa lo pida.
- **Carpetas que contienen algo protegido**: tampoco se tocan. Por ejemplo, `ProgramData\Microsoft` está bloqueada porque adentro está Defender.
- **Nombres genéricos nunca son residuos**: carpetas como `Microsoft`, `Windows`, `Google` o `Adobe` no se ofrecen como restos de un programa, aunque el programa se llame "Microsoft algo".
- **Cuarentena**: residuos, huérfanos, duplicados, descargas y MSI huérfanos se mueven a `C:\DiskHunter_Cuarentena` (oculta, en la misma unidad, así que mover es instantáneo). Se restauran desde *Historial y cuarentena* y se vacían solos a los 7 días (configurable). Si una carpeta está en uso y no se puede mover entera, se deja como está.
- **Registro**: cada clave se exporta a `.reg` antes de borrarla. Servicios y tareas también se respaldan.
- **Punto de restauración** antes de cambios importantes, como máximo uno cada 24 h para no llenar el disco.
- **Confirmación en dos pasos** para desinstalar, quitar bloatware y limpiezas que no son 100 % seguras.
- **Colores**: verde = seguro, amarillo = revisar, rojo = avanzado o peligroso.

**Lo que no se puede deshacer**: borrar `Windows.old` (ya no podés volver a la versión anterior de Windows), WinSxS con `/ResetBase` (ya no podés desinstalar actualizaciones instaladas), drivers viejos, cachés y temporales. El punto de restauración no recupera archivos borrados.

**Otras advertencias**
- `powercfg /h off` también desactiva el Inicio rápido. Si lo querés mantener, elegí hibernación *Reducida*.
- `pagefile.sys` no se modifica: la app sólo avisa si está sobredimensionado.
- El bloatware marcado en rojo (Store, Xbox Identity Provider, códecs, utilidades del fabricante, paneles de GPU) puede romper funciones.
- El módulo de seguridad es una revisión heurística y **no reemplaza a un antivirus**.

## Correr desde el código o compilar

Necesitás Windows 10/11 de 64 bits y **Python 3.11 a 3.15** con tkinter. PyInstaller todavía no soporta Python 3.16.

```powershell
git clone https://github.com/Ezequiel208/DISK-HUNTER.git
cd DISK-HUNTER
py -3.13 -m pip install -r requirements.txt
py -3.13 main.py
```

Sin permisos de administrador funciona en modo limitado. Para saltear la pregunta de elevación: `py main.py --no-admin`.

**Generar el `.exe`**: doble clic en `compilar_exe.bat`, que busca un Python compatible, instala dependencias y compila. A mano: `py -3.13 build.py`. El resultado queda en `dist\DiskHunter.exe`. Para ponerle ícono, dejá un `icon.ico` en la carpeta antes de compilar.

Las releases se compilan automáticamente con GitHub Actions al subir una etiqueta `v*` (ver `.github/workflows/release.yml`).

### Estructura

```
├── main.py            entrada, chequeo de Windows 64 bits y elevación
├── gui.py             interfaz (CustomTkinter + ttk.Treeview)
├── scanner.py         escaneo de disco, treemap, duplicados
├── cleaner.py         categorías, borrado seguro, cuarentena, puntos de restauración
├── programs.py        programas, uso real, desinstalación, residuos, huérfanos
├── bloatware.py       apps UWP, OneDrive, ajustes de privacidad
├── processes.py       procesos, firmas, inicio automático
├── services.py        servicios, perfiles, sugerencias
├── security.py        archivos de riesgo, hashes, extensiones, Defender
├── diagnostics.py     diagnóstico, puntuación, optimización, reportes
├── utils.py           tamaños, PowerShell, permisos, rutas, historial
├── config.py          constantes, categorías de limpieza y rutas protegidas
├── config/
│   ├── bloatware.json        apps UWP clasificadas y ajustes
│   ├── services.json         servicios con categoría y perfiles
│   ├── processes.json        procesos conocidos
│   └── malware_hashes.json   base local de hashes (sólo EICAR de prueba)
├── medir_disco.py/.bat       escaneo de sólo lectura
├── build.py / compilar_exe.bat   compilación con PyInstaller
└── requirements.txt
```

Los datos de la app (historial, ajustes, respaldos del registro, reportes y log) se guardan en `%ProgramData%\DiskHunter`.

### Ampliar las bases

- **Bloatware**: sumá entradas a `config/bloatware.json` (`match` es el nombre del paquete AppX y acepta `*`).
- **Servicios**: `config/services.json`, con categoría y valor para cada perfil.
- **Hashes de malware**: desde la pestaña Seguridad → *Importar hashes* podés cargar un `.txt` o `.csv` con SHA-256 (por ejemplo, exportaciones de MalwareBazaar).
- **Categorías de limpieza**: agregá un diccionario a `CLEAN_CATEGORIES` en `config.py`.

## Contribuir

Los reportes de errores y las ideas son bienvenidos en **[Issues](../../issues)**. Si es un error, contá tu versión de Windows y adjuntá el log (`%ProgramData%\DiskHunter\logs\diskhunter.log`), revisándolo antes porque tiene rutas de tu equipo.

Para un pull request: el código está comentado en español, mantené ese estilo y no agregues borrados que no pasen por `safe_remove_file` / `safe_remove_tree` (que consultan `is_protected_path`).

## Historial de versiones

Ver [CHANGELOG.md](CHANGELOG.md).

## Licencia

[MIT](LICENSE) © 2026 Ezequiel. Se entrega "tal cual", sin garantías.
