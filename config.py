# -*- coding: utf-8 -*-
"""
config.py - Constantes, categorías de limpieza, listas de seguridad y carga
de las bases locales en JSON (bloatware, servicios, procesos, hashes).

Para agregar una nueva categoría de limpieza alcanza con sumar un dict en
CLEAN_CATEGORIES; el resto del programa la toma automáticamente.
"""
from __future__ import annotations

from utils import load_json, resource_dir

APP_NAME = "Disk Hunter"
APP_VERSION = "1.2.0"

# Niveles de riesgo -> color en la interfaz
RISK_SAFE = "seguro"        # verde
RISK_REVIEW = "revisar"     # amarillo
RISK_DANGER = "avanzado"    # rojo
RISK_COLORS = {RISK_SAFE: "#3fb950", RISK_REVIEW: "#d29922", RISK_DANGER: "#f85149"}
RISK_LABELS = {RISK_SAFE: "Seguro", RISK_REVIEW: "Revisar", RISK_DANGER: "Avanzado"}

DEFAULT_SETTINGS = {
    "unused_days": 180,              # programas "sin uso" después de N días
    "large_file_mb": 100,            # umbral de archivo grande
    "duplicate_min_mb": 1,           # tamaño mínimo para buscar duplicados
    "old_download_days": 90,         # Descargas viejas
    "log_age_days": 7,               # logs más viejos que N días
    "quarantine_days": 7,            # días que se guarda la cuarentena
    "create_restore_point": True,
    "use_quarantine": True,          # mover a cuarentena en vez de borrar (residuos/duplicados)
}

# --------------------------------------------------------------------------
# RED DE SEGURIDAD. Nada dentro de estas rutas se borra jamás.
# --------------------------------------------------------------------------
PROTECTED_PATHS = [
    r"{WINDIR}\System32",
    r"{WINDIR}\SysWOW64",
    r"{WINDIR}\WinSxS",              # sólo se limpia vía DISM
    r"{WINDIR}\Boot",
    r"{WINDIR}\Fonts",
    r"{WINDIR}\servicing",
    r"{WINDIR}\assembly",
    r"{WINDIR}\Microsoft.NET",
    r"{WINDIR}\SystemApps",
    r"{WINDIR}\SystemResources",
    r"{WINDIR}\INF",
    r"{WINDIR}\Resources",
    r"{WINDIR}\security",
    r"{WINDIR}\ShellExperiences",
    r"{WINDIR}\ImmersiveControlPanel",
    r"{PROGRAMFILES}\WindowsApps",    # sólo vía Remove-AppxPackage
    r"{PROGRAMFILES}\Windows Defender",
    r"{PROGRAMFILES}\Common Files\microsoft shared",
    r"{PROGRAMDATA}\Microsoft\Windows Defender",
    r"{PROGRAMDATA}\Microsoft\Crypto",
    r"{PROGRAMDATA}\Microsoft\Windows\Start Menu",
    r"{PROGRAMDATA}\Microsoft\Network",
    r"{APPDATA}\Microsoft\Protect",            # claves DPAPI del usuario
    r"{APPDATA}\Microsoft\Credentials",
    r"{APPDATA}\Microsoft\Vault",
    r"{APPDATA}\Microsoft\SystemCertificates",
    r"{APPDATA}\Microsoft\Crypto",
    r"{APPDATA}\Microsoft\Windows\Start Menu",
    r"{LOCALAPPDATA}\Microsoft\Windows",
    r"{LOCALAPPDATA}\Microsoft\Credentials",
    r"{LOCALAPPDATA}\Packages",
    r"{LOCALLOW}\Microsoft",
    r"{SYSTEMDRIVE}System Volume Information",
    r"{SYSTEMDRIVE}Recovery",
    r"{SYSTEMDRIVE}Boot",
    r"{SYSTEMDRIVE}EFI",
]

# Raíces que no se pueden borrar en sí mismas (su contenido sí, si corresponde)
PROTECTED_EXACT = [
    r"{SYSTEMDRIVE}", r"{WINDIR}", r"{PROGRAMFILES}", r"{PROGRAMFILES86}",
    r"{PROGRAMDATA}", r"{USERPROFILE}", r"{SYSTEMDRIVE}Users", r"{LOCALAPPDATA}",
    r"{APPDATA}", r"{LOCALLOW}", r"{USERPROFILE}\Documents", r"{USERPROFILE}\Desktop",
    r"{DOWNLOADS}", r"{USERPROFILE}\Pictures", r"{USERPROFILE}\Videos", r"{USERPROFILE}\Music",
    r"{WINDIR}\Temp", r"{TEMP}", r"{WINDIR}\Installer", r"{WINDIR}\SoftwareDistribution",
]

# Archivos de sistema que el escáner marca como "no tocar" (se gestionan con comandos)
SYSTEM_FILES = ["pagefile.sys", "hiberfil.sys", "swapfile.sys", "dumpstack.log.tmp"]

# --------------------------------------------------------------------------
# CATEGORÍAS DE LIMPIEZA
#   paths: lista de (carpeta, patrón glob, recursivo)
#   mode:  "delete"     -> se borra el contenido directamente (cosas regenerables)
#          "quarantine" -> se mueve a cuarentena (se puede deshacer)
#          "special"    -> la maneja una función propia en cleaner.py
#   admin: requiere privilegios de administrador
# --------------------------------------------------------------------------
CLEAN_CATEGORIES = [
    {
        "id": "user_temp", "name": "Temporales del usuario", "group": "Temporales",
        "desc": "Archivos en %TEMP%. Los programas los recrean si los necesitan.",
        "risk": RISK_SAFE, "mode": "delete", "default": True, "min_age_hours": 24,
        "paths": [("{TEMP}", "*", True)],
    },
    {
        "id": "win_temp", "name": "Temporales de Windows", "group": "Temporales",
        "desc": r"C:\Windows\Temp. Restos de instaladores y del sistema.",
        "risk": RISK_SAFE, "mode": "delete", "default": True, "admin": True, "min_age_hours": 24,
        "paths": [(r"{WINDIR}\Temp", "*", True)],
    },
    {
        "id": "wu_download", "name": "Caché de Windows Update", "group": "Windows Update",
        "desc": "Actualizaciones ya descargadas e instaladas (SoftwareDistribution\\Download). "
                "Se detiene el servicio de Windows Update mientras se limpia.",
        "risk": RISK_SAFE, "mode": "special", "default": True, "admin": True,
        "paths": [(r"{WINDIR}\SoftwareDistribution\Download", "*", True)],
    },
    {
        "id": "delivery_opt", "name": "Caché de Optimización de distribución", "group": "Windows Update",
        "desc": "Pedazos de actualizaciones compartidos P2P. Se regenera.",
        "risk": RISK_SAFE, "mode": "special", "default": True, "admin": True,
        "paths": [(r"{WINDIR}\ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache", "*", True),
                  (r"{WINDIR}\SoftwareDistribution\DeliveryOptimization", "*", True)],
    },
    {
        "id": "component_store", "name": "Almacén de componentes (WinSxS)", "group": "Windows Update",
        "desc": "DISM /StartComponentCleanup: borra versiones viejas de componentes reemplazados "
                "por actualizaciones. Tarda varios minutos. Tamaño estimado.",
        "risk": RISK_SAFE, "mode": "special", "default": False, "admin": True, "paths": [],
    },
    {
        "id": "component_resetbase", "name": "WinSxS profundo (/ResetBase)", "group": "Windows Update",
        "desc": "Igual que el anterior pero además impide desinstalar las actualizaciones ya "
                "instaladas. Libera más espacio. No se puede deshacer.",
        "risk": RISK_DANGER, "mode": "special", "default": False, "admin": True, "paths": [],
    },
    {
        "id": "windows_old", "name": "Instalación anterior de Windows (Windows.old)", "group": "Migración Win10 → Win11",
        "desc": "Copia completa del Windows 10 anterior. Al borrarla ya no se puede volver a la versión previa.",
        "risk": RISK_REVIEW, "mode": "special", "default": False, "admin": True,
        "paths": [(r"{SYSTEMDRIVE}Windows.old", "*", True)],
    },
    {
        "id": "upgrade_leftovers", "name": "Restos de la actualización a Windows 11", "group": "Migración Win10 → Win11",
        "desc": "$Windows.~BT, $Windows.~WS, $WINDOWS.~Q, $GetCurrent, ESD y logs de Panther del upgrade.",
        "risk": RISK_REVIEW, "mode": "special", "default": False, "admin": True,
        "paths": [(r"{SYSTEMDRIVE}$Windows.~BT", "*", True), (r"{SYSTEMDRIVE}$Windows.~WS", "*", True),
                  (r"{SYSTEMDRIVE}$WINDOWS.~Q", "*", True), (r"{SYSTEMDRIVE}$GetCurrent", "*", True),
                  (r"{SYSTEMDRIVE}$WinREAgent", "*", True), (r"{SYSTEMDRIVE}ESD", "*", True),
                  (r"{SYSTEMDRIVE}Windows10Upgrade", "*", True)],
    },
    {
        "id": "installer_patchcache", "name": "Caché de parches de Windows Installer", "group": "Instaladores",
        "desc": r"C:\Windows\Installer\$PatchCache$. Copias de respaldo de archivos parcheados.",
        "risk": RISK_REVIEW, "mode": "delete", "default": False, "admin": True,
        "paths": [(r"{WINDIR}\Installer\$PatchCache$", "*", True)],
    },
    {
        "id": "installer_orphans", "name": "MSI/MSP huérfanos de Windows Installer", "group": "Instaladores",
        "desc": r"Paquetes en C:\Windows\Installer que ningún programa instalado referencia en el registro. "
                "Van a cuarentena (se pueden restaurar).",
        "risk": RISK_REVIEW, "mode": "special", "default": False, "admin": True, "paths": [],
    },
    {
        "id": "old_drivers", "name": "Drivers viejos en el Driver Store", "group": "Instaladores",
        "desc": "Versiones anteriores de drivers duplicados (pnputil). Los que están en uso Windows no deja borrarlos.",
        "risk": RISK_REVIEW, "mode": "special", "default": False, "admin": True, "paths": [],
    },
    {
        "id": "driver_installers", "name": "Instaladores de drivers extraídos", "group": "Instaladores",
        "desc": r"Carpetas típicas que dejan los instaladores de NVIDIA, AMD, Intel, Realtek (C:\NVIDIA, C:\AMD, C:\Intel, etc.).",
        "risk": RISK_SAFE, "mode": "delete", "default": True, "admin": True,
        "paths": [(r"{SYSTEMDRIVE}NVIDIA", "*", True), (r"{SYSTEMDRIVE}AMD", "*", True),
                  (r"{SYSTEMDRIVE}Intel", "*", True), (r"{SYSTEMDRIVE}Realtek", "*", True),
                  (r"{SYSTEMDRIVE}Drivers", "*", True), (r"{SYSTEMDRIVE}SWSetup", "*", True),
                  (r"{PROGRAMDATA}\NVIDIA Corporation\Downloader", "*", True),
                  (r"{PROGRAMFILES}\NVIDIA Corporation\Installer2", "*", True)],
    },
    {
        "id": "browser_cache", "name": "Caché de navegadores", "group": "Navegadores",
        "desc": "Chrome, Edge, Brave, Opera, Vivaldi y Firefox. No borra contraseñas, historial ni cookies. "
                "Conviene cerrar los navegadores antes.",
        "risk": RISK_SAFE, "mode": "special", "default": True, "paths": [],
    },
    {
        "id": "shader_cache", "name": "Cachés de shaders (DirectX / GPU)", "group": "Juegos",
        "desc": "D3DSCache, NVIDIA DXCache/GLCache, AMD DxCache. Se regeneran al jugar (los primeros minutos puede haber tirones).",
        "risk": RISK_SAFE, "mode": "delete", "default": True,
        "paths": [(r"{LOCALAPPDATA}\D3DSCache", "*", True), (r"{LOCALAPPDATA}\NVIDIA\DXCache", "*", True),
                  (r"{LOCALAPPDATA}\NVIDIA\GLCache", "*", True), (r"{LOCALAPPDATA}\AMD\DxCache", "*", True),
                  (r"{LOCALAPPDATA}\AMD\DxcCache", "*", True), (r"{LOCALAPPDATA}\AMD\VkCache", "*", True),
                  (r"{LOCALLOW}\NVIDIA\PerDriverVersion\DXCache", "*", True),
                  (r"{LOCALLOW}\Intel\ShaderCache", "*", True)],
    },
    {
        "id": "launcher_cache", "name": "Cachés de launchers de juegos", "group": "Juegos",
        "desc": "Steam (htmlcache, appcache, descargas a medias), Epic, Battle.net, EA, Ubisoft. No toca los juegos instalados.",
        "risk": RISK_SAFE, "mode": "special", "default": True, "paths": [],
    },
    {
        "id": "thumbnails", "name": "Caché de miniaturas", "group": "Sistema",
        "desc": "thumbcache_*.db / iconcache_*.db del Explorador. Se regenera.",
        "risk": RISK_SAFE, "mode": "delete", "default": True,
        "paths": [(r"{LOCALAPPDATA}\Microsoft\Windows\Explorer", "thumbcache_*.db", False),
                  (r"{LOCALAPPDATA}\Microsoft\Windows\Explorer", "iconcache_*.db", False)],
    },
    {
        "id": "crash_dumps", "name": "Volcados de memoria (crash dumps)", "group": "Errores y logs",
        "desc": "MEMORY.DMP, Minidump y CrashDumps de programas. Sólo sirven para depurar cuelgues ya pasados.",
        "risk": RISK_SAFE, "mode": "delete", "default": True, "admin": True,
        "paths": [(r"{WINDIR}", "MEMORY.DMP", False), (r"{WINDIR}\Minidump", "*", True),
                  (r"{WINDIR}\LiveKernelReports", "*.dmp", True),
                  (r"{LOCALAPPDATA}\CrashDumps", "*", True)],
    },
    {
        "id": "wer", "name": "Reportes de error de Windows", "group": "Errores y logs",
        "desc": "Informes de Windows Error Reporting en cola y archivados.",
        "risk": RISK_SAFE, "mode": "delete", "default": True, "admin": True,
        "paths": [(r"{PROGRAMDATA}\Microsoft\Windows\WER\ReportArchive", "*", True),
                  (r"{PROGRAMDATA}\Microsoft\Windows\WER\ReportQueue", "*", True),
                  (r"{PROGRAMDATA}\Microsoft\Windows\WER\Temp", "*", True),
                  (r"{LOCALAPPDATA}\Microsoft\Windows\WER", "*", True)],
    },
    {
        "id": "system_logs", "name": "Logs del sistema antiguos", "group": "Errores y logs",
        "desc": "Logs de CBS, DISM, Panther, WindowsUpdate y setup con más de N días.",
        "risk": RISK_SAFE, "mode": "delete", "default": True, "admin": True, "min_age_days_setting": "log_age_days",
        "paths": [(r"{WINDIR}\Logs", "*.log", True), (r"{WINDIR}\Logs", "*.cab", True),
                  (r"{WINDIR}\Logs", "*.etl", True), (r"{WINDIR}\Panther", "*.log", True),
                  (r"{WINDIR}\debug", "*.log", True), (r"{WINDIR}\inf", "setupapi*.log", False),
                  (r"{WINDIR}\SoftwareDistribution\DataStore\Logs", "*.log", False)],
    },
    {
        "id": "dns_cache", "name": "Caché DNS", "group": "Sistema",
        "desc": "ipconfig /flushdns. No ocupa disco, pero resuelve problemas de navegación.",
        "risk": RISK_SAFE, "mode": "special", "default": True, "paths": [],
    },
    {
        "id": "shadow_copies", "name": "Puntos de restauración antiguos", "group": "Sistema",
        "desc": "Instantáneas de volumen (puntos de restauración). Se borran todas menos la más reciente. "
                "Cada limpieza grande de Windows o de Disk Hunter puede sumar varios GB acá.",
        "risk": RISK_REVIEW, "mode": "special", "default": False, "admin": True, "paths": [],
    },
    {
        "id": "recycle_bin", "name": "Papelera de reciclaje", "group": "Sistema",
        "desc": "Vacía la papelera de todas las unidades.",
        "risk": RISK_REVIEW, "mode": "special", "default": True, "paths": [],
    },
    {
        "id": "store_cache", "name": "Caché de Microsoft Store y apps UWP", "group": "Sistema",
        "desc": "Carpetas LocalCache/TempState/INetCache de las apps de la Store.",
        "risk": RISK_SAFE, "mode": "special", "default": True, "paths": [],
    },
    {
        "id": "old_downloads", "name": "Descargas antiguas", "group": "Usuario",
        "desc": "Archivos en Descargas que no se modifican hace más de N días. Revisá la lista: van a cuarentena.",
        "risk": RISK_REVIEW, "mode": "quarantine", "default": False, "min_age_days_setting": "old_download_days",
        "paths": [("{DOWNLOADS}", "*", False)], "itemize": True,
    },
    {
        "id": "hibernation", "name": "Archivo de hibernación (hiberfil.sys)", "group": "Archivos de sistema",
        "desc": "powercfg /h off libera el tamaño completo (desactiva hibernación e inicio rápido). "
                "Alternativa: 'reducido' mantiene inicio rápido.",
        "risk": RISK_REVIEW, "mode": "special", "default": False, "admin": True, "paths": [],
    },
    {
        "id": "compact_os", "name": "Compresión del sistema (CompactOS)", "group": "Archivos de sistema",
        "desc": "Comprime los binarios de Windows de forma transparente (2-4 GB típicos). En SSD el impacto en rendimiento es mínimo.",
        "risk": RISK_REVIEW, "mode": "special", "default": False, "admin": True, "paths": [],
    },
]

# --------------------------------------------------------------------------
# Navegadores basados en Chromium: (nombre, carpeta User Data)
# --------------------------------------------------------------------------
CHROMIUM_BROWSERS = [
    ("Chrome", r"{LOCALAPPDATA}\Google\Chrome\User Data"),
    ("Edge", r"{LOCALAPPDATA}\Microsoft\Edge\User Data"),
    ("Brave", r"{LOCALAPPDATA}\BraveSoftware\Brave-Browser\User Data"),
    ("Vivaldi", r"{LOCALAPPDATA}\Vivaldi\User Data"),
    ("Opera", r"{APPDATA}\Opera Software\Opera Stable"),
    ("Opera GX", r"{APPDATA}\Opera Software\Opera GX Stable"),
    ("Chromium", r"{LOCALAPPDATA}\Chromium\User Data"),
]
# Subcarpetas de caché dentro de cada perfil (no tocan datos del usuario)
CHROMIUM_CACHE_DIRS = ["Cache", "Code Cache", "GPUCache", "DawnCache", "DawnGraphiteCache",
                       "DawnWebGPUCache", r"Service Worker\CacheStorage", r"Service Worker\ScriptCache",
                       "Media Cache", "ShaderCache", "GrShaderCache", "GraphiteDawnCache"]
CHROMIUM_ROOT_CACHE_DIRS = ["ShaderCache", "GrShaderCache", "GraphiteDawnCache", "component_crx_cache",
                            "Crashpad\\reports"]
FIREFOX_PROFILES = r"{LOCALAPPDATA}\Mozilla\Firefox\Profiles"
FIREFOX_ROAMING_PROFILES = r"{APPDATA}\Mozilla\Firefox\Profiles"

# Cachés de launchers (rutas relativas a sus carpetas de instalación conocidas)
LAUNCHER_CACHES = [
    r"{PROGRAMFILES86}\Steam\appcache\httpcache",
    r"{PROGRAMFILES86}\Steam\htmlcache",
    r"{PROGRAMFILES86}\Steam\depotcache",
    r"{PROGRAMFILES86}\Steam\logs",
    r"{PROGRAMFILES86}\Steam\dumps",
    r"{LOCALAPPDATA}\Steam\htmlcache",
    r"{LOCALAPPDATA}\EpicGamesLauncher\Saved\webcache",
    r"{LOCALAPPDATA}\EpicGamesLauncher\Saved\webcache_4147",
    r"{LOCALAPPDATA}\EpicGamesLauncher\Saved\webcache_4430",
    r"{LOCALAPPDATA}\EpicGamesLauncher\Saved\Logs",
    r"{PROGRAMDATA}\Epic\EpicGamesLauncher\Data\Manifests\Pending",
    r"{PROGRAMDATA}\Battle.net\Agent\data\cache",
    r"{LOCALAPPDATA}\Battle.net\Cache",
    r"{LOCALAPPDATA}\Battle.net\BrowserCache",
    r"{LOCALAPPDATA}\Electronic Arts\EA Desktop\cache",
    r"{LOCALAPPDATA}\EADesktop\cache",
    r"{LOCALAPPDATA}\Ubisoft Game Launcher\cache",
    r"{PROGRAMFILES86}\Ubisoft\Ubisoft Game Launcher\cache\http",
    r"{PROGRAMFILES86}\Ubisoft\Ubisoft Game Launcher\logs",
    r"{LOCALAPPDATA}\Riot Games\Riot Client\Cache",
    r"{APPDATA}\discord\Cache",
    r"{APPDATA}\discord\Code Cache",
    r"{APPDATA}\discord\GPUCache",
    r"{APPDATA}\Spotify\Data",
    r"{LOCALAPPDATA}\Spotify\Data",
    r"{LOCALAPPDATA}\Spotify\Storage",
]

# --------------------------------------------------------------------------
# Carpetas que el detector de huérfanos IGNORA (son de Windows / comunes)
# --------------------------------------------------------------------------
ORPHAN_IGNORE = {
    "common files", "internet explorer", "windows defender", "windows mail", "windows media player",
    "windows multimedia platform", "windows nt", "windows photo viewer", "windows portable devices",
    "windows security", "windows sidebar", "windowsapps", "windowspowershell", "microsoft.net",
    "modifiablewindowsapps", "reference assemblies", "msbuild", "uninstall information",
    "windows defender advanced threat protection", "microsoft update health tools", "packages",
    "microsoft", "windows", "temp", "package cache", "regid.1991-06.com.microsoft", "ssh",
    "usoshared", "usoprivate", "softwaredistribution", "comms", "connecteddevicesplatform",
    "d3dscache", "crashdumps", "programs", "publishers", "virtualstore", "history", "inetcache",
    "peerdistrepub", "placeholdertilelogofolder", "fontcache", "dbg", "desktop.ini", "application data",
    "nvidia corporation", "nvidia", "intel", "amd", "realtek", "mozilla", "google", "adobe",
    "sun", "oracle", "java", "regid.1991-06.com.microsoft", "package cache", "squirreltemp",
    "identities", "microsoftedge", "mozilla firefox", "templates", "start menu", "media center programs",
    "lenovo", "dell", "hp", "asus", "acer", "msi", "toshiba", "intel corporation", "realtek semiconductor corp",
    "mysql", "docker", "git", "ollama", "pip", "npm", "npm-cache", "nuget", "python", "jetbrains",
    "code", "github", "cursor", "claude", "anthropic", "anthropicclaude",
}
# Carpetas de la RAÍZ de la unidad (C:\) que nunca son huérfanas. Lo demás en C:\
# (p. ej. "Riot Games", "Games", restos de juegos) se revisa como cualquier carpeta.
ROOT_IGNORE = {
    "windows", "program files", "program files (x86)", "programdata", "users", "perflogs", "recovery",
    "system volume information", "$recycle.bin", "$windows.~bt", "$windows.~ws", "$winreagent", "$sysreset",
    "windows.old", "diskhunter_cuarentena", "documents and settings", "boot", "efi", "esd", "config.msi",
    "msocache", "onedrivetemp", "xboxgames", "inetpub", "intel", "amd", "nvidia", "drivers", "swsetup",
    "$getcurrent", "$windows.~q", "windows10upgrade", "dumpstack.log.tmp", "msys64", "cygwin64", "tools",
}
# Prefijos de carpetas de usuario/sistema que nunca se listan como huérfanas
ORPHAN_IGNORE_PREFIX = ("microsoft", "windows", "{", "regid", ".", "$", "_", "packages", "nvidia", "intel", "amd")

# Programas potencialmente no deseados (PUP) conocidos: por nombre o editor
PUP_NAMES = [
    "driver booster", "driver easy", "driver support", "driverpack", "drivermax", "advanced systemcare",
    "iobit", "smart defrag", "advanced driver updater", "pc cleaner", "pc optimizer", "mypc", "reimage",
    "restoro", "fortect", "outbyte", "auslogics", "pc accelerate", "speedupmypc", "regclean", "registry cleaner",
    "wise care", "segurazo", "safe search", "searchprotect", "conduit", "babylon", "ask toolbar", "delta toolbar",
    "web companion", "webcompanion", "bytefence", "shield antivirus", "total av", "totalav", "pc app store",
    "wave browser", "wavesor", "onelaunch", "shift browser", "mcafee webadvisor", "mcafee security scan",
    "avast safeprice", "avg secure browser", "norton safe search", "yahoo toolbar", "bing bar", "kingsoft",
    "baidu", "360 total security", "tencent", "hola vpn", "browser assistant", "pdf converter", "mywebsearch",
    "coupon", "wajam", "crossrider", "superfish", "opencandy", "installcore", "relevantknowledge",
    "spigot", "slimcleaner", "systweak", "pc speed maximizer", "boost pc", "cleanmypc", "glary utilities",
    "uniblue", "winzip driver updater", "winzip system utilities", "avg tuneup", "avast cleanup",
    "ccleaner browser", "avast secure browser", "web assistant", "launcher assistant",
]
PUP_PUBLISHERS = ["iobit", "reimage", "restoro", "systweak", "outbyte", "wavesor", "polarity technologies",
                  "spigot", "clientconnect", "lavasoft", "adaware", "bytefence", "segurazo", "onelaunch",
                  "shift technologies", "kingsoft", "baidu", "auslogics", "uniblue", "slimware"]

# Ubicaciones típicas de malware (para procesos y escaneo de seguridad)
SUSPICIOUS_DIRS = [r"{TEMP}", r"{WINDIR}\Temp", r"{APPDATA}", r"{LOCALAPPDATA}\Temp",
                   r"{PUBLIC}", r"{PROGRAMDATA}", r"{DOWNLOADS}", r"{USERPROFILE}\AppData\LocalLow"]
# Nombres de procesos de sistema que el malware suele imitar
SYSTEM_NAME_IMPERSONATION = ["svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "services.exe",
                             "smss.exe", "explorer.exe", "dwm.exe", "spoolsv.exe", "taskhostw.exe",
                             "rundll32.exe", "conhost.exe", "wininit.exe", "sihost.exe", "ctfmon.exe"]
RISKY_EXTENSIONS = {".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse",
                    ".wsf", ".hta", ".lnk", ".com", ".pif", ".msi", ".jar"}

# Extensiones -> tipo para clasificar el análisis de disco
FILE_TYPES = {
    "Video": {".mp4", ".mkv", ".avi", ".mov", ".wmv", ".flv", ".webm", ".m4v", ".ts"},
    "Imágenes": {".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".heic", ".raw", ".psd", ".tif", ".tiff"},
    "Audio": {".mp3", ".wav", ".flac", ".aac", ".ogg", ".m4a", ".wma"},
    "Comprimidos": {".zip", ".rar", ".7z", ".tar", ".gz", ".bz2", ".xz", ".cab"},
    "Instaladores / ISO": {".iso", ".img", ".msi", ".msp", ".exe", ".esd", ".wim", ".appx", ".msix"},
    "Documentos": {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".odt"},
    "Juegos / datos": {".pak", ".vpk", ".bsa", ".ba2", ".forge", ".bundle", ".assets", ".arc", ".dat", ".bin"},
    "Máquinas virtuales": {".vhd", ".vhdx", ".vmdk", ".vdi", ".qcow2"},
    "Logs / dumps": {".log", ".dmp", ".etl", ".mdmp"},
    "Bases de datos": {".db", ".sqlite", ".mdf", ".ldf", ".edb"},
    "Temporales": {".tmp", ".temp", ".bak", ".old", ".chk"},
}

# Carpetas excluidas de la búsqueda de duplicados (sistema / programas)
DUPLICATE_EXCLUDE = [r"{WINDIR}", r"{PROGRAMFILES}", r"{PROGRAMFILES86}", r"{PROGRAMDATA}",
                     r"{LOCALAPPDATA}", r"{APPDATA}", r"{SYSTEMDRIVE}$Recycle.Bin",
                     r"{SYSTEMDRIVE}System Volume Information", r"{SYSTEMDRIVE}DiskHunter_Cuarentena",
                     r"{SYSTEMDRIVE}Windows.old"]


# --------------------------------------------------------------------------
# Bases locales en JSON
# --------------------------------------------------------------------------
def _cfg(name: str):
    return resource_dir() / "config" / name


def load_bloatware_db() -> list[dict]:
    return load_json(_cfg("bloatware.json"), {}).get("apps", [])


def load_services_db() -> dict:
    return load_json(_cfg("services.json"), {})


def load_processes_db() -> dict:
    return load_json(_cfg("processes.json"), {}).get("processes", {})


def load_malware_hashes() -> dict:
    """Base de hashes conocidos {sha256: nombre}. Se puede ampliar a mano."""
    from utils import data_dir
    base = load_json(_cfg("malware_hashes.json"), {}).get("sha256", {})
    extra = load_json(data_dir() / "malware_hashes_extra.json", {}).get("sha256", {})
    base.update({k.lower(): v for k, v in extra.items()})
    return {k.lower(): v for k, v in base.items()}
