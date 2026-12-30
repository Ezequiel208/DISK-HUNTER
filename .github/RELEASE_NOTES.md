## Disk Hunter 1.2.0

Analizador de disco, limpiador profundo y optimizador para Windows 10 y 11.

**Descarga:** `DiskHunter.exe` (portable, no necesita Python). Pide permisos de administrador al abrirse.

### Novedades
- Corrige un error de la 1.0 por el que la búsqueda de residuos podía tomar las carpetas generales `Microsoft` de AppData y ProgramData como restos de un programa.
- No se puede tocar ninguna carpeta que contenga algo protegido, y se protegen las claves y credenciales del usuario.
- Carpetas huérfanas en la raíz de `C:\` y de launchers de juegos desinstalados.
- Como máximo un punto de restauración cada 24 h, y nueva categoría para borrar los viejos.

Detalle completo en [CHANGELOG.md](https://github.com/Ezequiel208/DISK-HUNTER/blob/main/CHANGELOG.md).

### Verificar la descarga
```powershell
Get-FileHash .\DiskHunter.exe -Algorithm SHA256
```
Tiene que coincidir con el contenido de `DiskHunter.exe.sha256`.

> Windows SmartScreen puede mostrar un aviso porque el ejecutable no está firmado con un certificado comercial: **Más información → Ejecutar de todas formas**.

> Disk Hunter borra archivos y cambia configuraciones de Windows. Leé cada lista antes de confirmar. Se distribuye sin garantía (licencia MIT).
