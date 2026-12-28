<div align="center">

<img src="docs/img/banner.svg" alt="TAI Booster 3.1" width="100%">

<br><br>

# TAI Booster 3.1

**Aplicación portable para Windows 10 y Windows 11 (x64) escrita en Rust y Slint. Gestiona memoria RAM/VRAM, archivos temporales, espacio en disco, bibliotecas de fotos, software instalado, drivers, ajustes del sistema y diagnóstico de hardware.**

<br>

[![Descargar v3.1](https://img.shields.io/badge/Descargar-v3.1%20Win64-0EA5E9?style=for-the-badge&logo=windows&logoColor=white)](https://github.com/EA2OY/TAI-Booster/releases/latest)
[![Rust](https://img.shields.io/badge/Rust-10%20crates-F59E0B?style=for-the-badge&logo=rust&logoColor=white)](crates/)
[![Arquitectura](https://img.shields.io/badge/Docs-Arquitectura-10B981?style=for-the-badge&logo=readthedocs&logoColor=white)](docs/ARCHITECTURE.md)
[![Ko-fi](https://img.shields.io/badge/Ko--fi-Invítame%20a%20un%20café-ff5e5b?style=for-the-badge&logo=kofi&logoColor=white)](https://ko-fi.com/ea2oy)

[![UI: 0 MB VRAM](https://img.shields.io/badge/VRAM%20UI-0%20MB-10B981?style=flat-square)](#requisitos-y-portabilidad)
[![CRT estático](https://img.shields.io/badge/CRT-%2Bcrt--static-0284C7?style=flat-square)](#requisitos-y-portabilidad)
[![Red: Offline](https://img.shields.io/badge/Red-Offline%20por%20defecto-6366F1?style=flat-square)](#seguridad-y-privacidad)
[![Licencia: MIT](https://img.shields.io/badge/Licencia-MIT-334155?style=flat-square)](LICENSE)

[Resumen](#resumen) · [Módulos](#módulos) · [Descarga](#descarga-y-uso) · [Compilación](#compilación-desde-el-código-fuente) · [Arquitectura](#arquitectura) · [Seguridad](#seguridad-y-privacidad)

</div>

---

## Resumen

TAI Booster reúne herramientas de mantenimiento de Windows en un único ejecutable (`TAI-Booster.exe`) sin instalador.

- **Interfaz en CPU (`0 MB VRAM`):** Slint renderiza por software (`renderer-software`). No reserva VRAM de la GPU al ejecutar modelos de IA local (`Strata`, `llama.cpp`, `Ollama`, `ComfyUI`) o videojuegos.
- **Sin dependencias externas:** Compilado con CRT estático (`+crt-static`). No requiere `VCRUNTIME140.dll`, `MSVCP140.dll`, `.NET`, WebView2 ni `exiftool.exe`.
- **Feedback en vivo:** Todas las tareas muestran barra de progreso, ruta actual, botón **Cancelar**, resumen **Antes / Después** con copia al portapapeles, consola de registro en hora local y visor de bloqueos de archivo (**Restart Manager**).

| Función | Herramientas equivalentes | Implementación en TAI Booster 3.1 |
| :--- | :--- | :--- |
| Liberación de RAM / VRAM | Process Clean, Mem Reduct, ISLC | Purga de kernel en 2 pasadas, guardián ISLC (0.5 ms) y exclusiones por categoría |
| Limpieza de disco y registro | CCleaner | 28+ categorías con vista previa por archivo y 11 reglas de registro con backup `.reg` |
| Mapa de ocupación de disco | SpaceMonger, WinDirStat | Treemap plano 1:1 HiDPI, menú contextual, exclusión de mountpoints NTFS y cloud |
| Deduplicación y orden de fotos | ExifTool | Parser binario EXIF/RAW/MP4 en Rust, WIC `dHash`, modo solo lectura y rollback |
| Desinstalación e inicio | Revo Uninstaller, Autoruns | Desinstalador Win32/UWP, búsqueda de restos, `StartupApproved` y `winget` |
| Gestión de drivers | DriverStore Explorer (RAPR) | Escáner PnP offline (`VID:PID`), WUA bajo demanda y limpieza DriverStore vía SetupAPI |
| Diagnóstico de hardware | GPU-Z, CrystalDiskMark, LatencyMon | Bus PCIe/ASPM/ReBAR, SMART NVMe (`0x02`), benchmark 4 MB/4K sin caché y monitor DPC/ISR |

---

## Módulos

### 1. Optimizador RAM / VRAM
- **Limpieza en 2 pasadas:** Vacía *Working Sets*, *System File Cache*, *Modified Page List* y *Standby List*. Incluye modo **Liberación Máxima** con reinicio de `explorer.exe`.
- **Selector de exclusiones en 2 zonas:** Detecta procesos activos de VPN (Tailscale, WireGuard, OpenVPN, NordVPN, Mullvad, Proton, ZeroTier), acceso remoto (AnyDesk, TeamViewer, RustDesk, Parsec, Chrome Remote Desktop), servidores multimedia y transcodificación (`ffmpeg`/`tdarr`, Plex, Jellyfin, Kodi, suite `*arr`), audio dedicado (SteelSeries GG, Voicemeeter, Sonar), monitores de rendimiento (MSI Afterburner, RTSS, HWiNFO) y mensajería (Discord, Telegram, WhatsApp). Guarda la selección en `config.toml`.
- **Guardián ISLC:** Mantiene la resolución del temporizador en 0.5 ms y purga la *Standby List* al superar el umbral configurado.
- **Purga granular y Modo Eco:** Muestra *Commit Charge* y *SysCache* (`K32GetPerformanceInfo`), permite purgar cada lista por separado, calcula RAM/VRAM por proceso y aplica prioridad baja + E-Cores por aplicación.

### 2. Modo Lanzador
- Ejecuta una limpieza previa, inicia el programa seleccionado sin elevar privilegios (`spawn_unelevated`) y restaura el estado al cerrar el proceso (*Job Object* con opción de restauración manual).
- **Políticas de CPU Sets (`SetProcessDefaultCpuSets`):** `Automático`, `Solo P-Cores`, `Preferir CCD0 (Ryzen X3D)` y `Solo E-Cores`.
- Guarda hasta 8 perfiles en `config.toml`.

### 3. Limpiador de Disco y Registro
- **28+ categorías:** Temporales de Windows, Windows Update, Delivery Optimization, WER/Minidumps, `MEMORY.DMP`, logs (>24 h), cachés de miniaturas/iconos/fuentes, Prefetch (>30 días), extractores `C:\NVIDIA` y `C:\AMD`, portapapeles, perfiles de navegadores (Chrome, Edge, Brave, Vivaldi, Opera/GX, Firefox, LibreWolf), Discord, VS Code/Cursor, Steam/Spotify, `pip`/`uv`, HuggingFace `.locks`/`.incomplete`, PyTorch/Triton/CUDA, caché de shaders GPU y Papelera.
- **Auditoria previa y exclusiones:** Lista cada archivo antes del borrado, permite excluir rutas y genera un informe por categoría al terminar.
- **Registro (11 reglas):** Valida rutas solo en volúmenes locales (`DRIVE_FIXED`). Crea una copia `.reg` en UTF-16LE con `File::sync_all()` antes de modificar claves y permite restaurar copias anteriores por fecha.
- **Accesos directos rotos (`.lnk`):** Analiza destinos vía `IShellLinkW` y `SHGetKnownFolderPath` (compatible con redirección de OneDrive).

### 4. Mapa de Disco y Herramientas de Archivos
- **Mapa plano 1:1 HiDPI:** Rasterizado en CPU con `ab_glyph`. Muestra carpetas y archivos por área proporcional, soporta zoom con rueda del ratón y menú contextual con clic derecho.
- **Control de volúmenes y nube:** Ignora puntos de montaje NTFS y enlaces simbólicos para no duplicar espacio. Lee el tamaño real en disco (`GetCompressedFileSizeW`) para no descargar archivos en la nube de OneDrive.
- **Top 100 y categorías:** Filtra archivos por tamaño (>100 MB, >500 MB, >1 GB) y antigüedad (+90 días, +1 año) con salto directo al mapa.
- **Duplicados (3 fases):** Agrupa por tamaño, compara 4 KB iniciales/finales y valida con `BLAKE2b-256` paralelo (`rayon`). Mantiene siempre un original.
- **Utilidades adicionales:** Eliminación de archivos de 0 bytes y carpetas vacías (protege `.git`, `.hg`, `.svn`, `node_modules`, `.gitkeep`, `__init__.py`, `py.typed`, `desktop.ini`), escáner de flujos NTFS alternativos (ADS) y borrado con sobrescritura aleatoria (`BCryptGenRandom`) y renombrado MFT.

### 5. Fotos y Media Pro (`tai-photos`)
- **Formatos soportados:** 19 formatos de imagen (JPG, PNG, HEIC/HEIF, WebP, RAW `CR2`/`CR3`/`NEF`/`ARW`/`DNG`/`ORF`/`RW2`) y 6 de vídeo (`MP4`, `MOV`, `AVI`, `MKV`, `M4V`, `3GP`).
- **Extracción de metadatos en Rust:** Lee EXIF en JPEG (`APP1`) y TIFF/RAW (`II`/`MM`), fechas ISO BMFF (`moov→mvhd`) en MP4/MOV, archivos `.picasa.ini`, sidecars JSON de Google Takeout y patrones de fecha en nombres de archivo. Clasifica el origen (Cámara, WhatsApp, Telegram, Captura, Vídeo).
- **Deduplicación exacta y similitud visual:** Usa `BLAKE2b-256` en 3 fases para copias exactas. Opcionalmente calcula `dHash` de 64 bits mediante **Windows Imaging Component (`IWICImagingFactory`)** con indexado LSH `4×16-bit` (`distancia ≤ 3`). Los grupos visuales se mantienen separados y requieren aprobación manual antes de cualquier acción.
- **Dos modos de ejecución:**
  - **Consolidar en destino (solo lectura en orígenes):** Comprueba espacio libre (`GetDiskFreeSpaceExW`), copia archivos, verifica el hash `BLAKE2b-256` en destino, resuelve colisiones con sufijo `_{hash8}` y aplica 4 plantillas de carpetas (incluida la preservación de carpetas con nombre descriptivo).
  - **Limpiar in-situ:** Mueve duplicados a la Papelera (`FOFX_RECYCLEONDELETE`) o a una cuarentena en la misma unidad (`<Unidad>:\_TAI_PhotoQuarantine\`).
- **Reglas, reparación y vista previa:** 8 reglas de selección de original (incluida prioridad por palabras clave), fusión de metadatos (*Smart Merge*), reparación de fechas por proximidad (±15 archivos vecinos) y comparador visual lado a lado con miniaturas `RGBA8` en CPU.
- **Caché, historial y recuperación:** Caché incremental atómica por unidad (`path`, tamaño, `mtime`), exportación de manifiestos CSV y HTML, rollback de sesiones y limpieza diferida de originales tras verificar existencia, tamaño y hash `BLAKE2b-256` en destino.

### 6. Software y Arranque
- **Inicio de Windows:** Activa o desactiva entradas `Run`, carpetas de inicio y tareas programadas mediante `StartupApproved` (12 bytes) con copia XML de tareas.
- **Desinstalador y restos:** Ejecuta desinstaladores Win32 (`CreateProcessW` / `ShellExecuteExW`) y UWP (con lista de bloqueo para paquetes críticos del sistema). Busca carpetas residuales en `AppData` y `ProgramData` y las envía a la Papelera.
- **Utilidades de gestión:** Actualización bajo demanda con `winget` (salida en consola y cancelación), bloqueo reversible de entradas del menú contextual (`Shell Extensions\Blocked`), cambio Automático/Manual de servicios de terceros con snapshot de restauración y visor de extensiones de navegadores.

### 7. Sistema, Red y Tweaks
- **Tweaks (18+ opciones):** Telemetría, publicidad, Bing, Widgets, Copilot, `hiberfil.sys` (muestra el tamaño real en GB), aceleración de ratón 1:1, GameDVR, HAGS, MMCSS y NetThrottling. Guarda un snapshot JSON para restaurar el estado original.
- **Red y DNS:** Mide latencia real mediante consultas UDP RFC 1035 (Cloudflare, Google, Quad9, AdGuard, OpenDNS), aplica DNS por adaptador, restaura DHCP, ejecuta *Flush DNS* (`dnsapi.dll`), reinicia Winsock/IP y alterna el algoritmo de Nagle.
- **Reparación y VSS:** Ejecuta `DISM` (WinSxS / RestoreHealth) y `sfc /scannow` con decodificación UTF-16LE/OEM, reconstruye la caché de iconos, elimina `C:\Windows.old` y crea puntos de restauración VSS (`SRSetRestorePointW`).

### 8. Centro de Drivers
- **Dispositivos sin driver o con error:** Escanea dispositivos PnP sin conexión (Código 28 y errores), identifica `VID:PID`, `SUBSYS` y `ACPI`, abre búsquedas en Windows Update o Microsoft Update Catalog bajo demanda, instala paquetes `.cab`/`.inf`/`.zip` y genera una copia completa con `Restaurar-Drivers.bat`.
- **Limpieza de DriverStore:** Cruza `pnputil /enum-drivers` con SetupAPI (`DEVPKEY_Device_DriverInfPath` y `DEVPKEY_Device_DriverExtendedInfs`) para borrar solo versiones antiguas sin uso y sin `/force`.

### 9. Diagnóstico de Hardware
- **Inventario y cuello de botella:** Inspecciona CPU y plan de energía (topología P/E-Cores, Ryzen X3D, límite de Turbo), RAM (SMBIOS Type 3/17), enlace PCIe real de GPU (Root Port, ASPM, ReBAR) y calcula la capacidad estimada para modelos GGUF Q4 en VRAM y en modo híbrido RAM+VRAM.
- **Almacenamiento y latencia:** Ejecuta benchmark sin caché (4 MB secuencial y 4K aleatorio), lee **SMART NVMe Log Page `0x02`** (desgaste, TBW, horas, temperatura, errores) y monitoriza latencia **DPC / ISR** a 1 Hz mediante contadores PDH.

---

## Descarga y uso

1. Abre la sección de [Releases](https://github.com/EA2OY/TAI-Booster/releases/latest).
2. Descarga `TAI-Booster-3.1-Final-Release-Win64.zip` o el binario `TAI-Booster.exe`.
3. Ejecuta `TAI-Booster.exe` y acepta la elevación UAC.
4. Opcional: comprueba el hash SHA-256 con el archivo `SHA256.txt` de la release:

```powershell
Get-FileHash .\TAI-Booster.exe -Algorithm SHA256
```

### Requisitos y portabilidad
- **Sistema operativo:** Windows 10 o Windows 11 (x64) en ediciones Home, Pro, Enterprise, IoT, LTSC o Server.
- **Instalación:** Ninguna. Ejecutable único con enlace estático (`+crt-static`).

---

## Compilación desde el código fuente

Requisitos: Rust (`x86_64-pc-windows-msvc`) y Visual Studio Build Tools (C++ Desktop / Windows SDK).

```powershell
# 1. Clonar el repositorio
git clone https://github.com/EA2OY/TAI-Booster.git
cd TAI-Booster

# 2. Ejecutar los tests unitarios de los 9 crates de motor
cargo test -p tai-core -p tai-diag -p tai-startup -p tai-clean -p tai-drivers -p tai-diskmap -p tai-apps -p tai-system -p tai-photos

# 3. Compilar el binario Release con CRT estático (.cargo/config.toml)
cargo build --release --target x86_64-pc-windows-msvc -p tai-booster
```

Salida: `target\x86_64-pc-windows-msvc\release\tai-booster.exe`.

---

## Arquitectura

Workspace de 10 crates en Rust con interfaz Slint 1.9 (`renderer-software`):

```mermaid
flowchart LR
    UI["tai-booster (Slint 1.9 · 0 MB VRAM · 9 Bridges)"]
    UI --> CORE["tai-core (RAM/VRAM · ISLC · CPU Sets · Locksmith)"]
    UI --> CLEAN["tai-clean (28+ Cat · Registro .reg · .lnk)"]
    UI --> DISK["tai-diskmap (Treemap 1:1 · BLAKE2b · ADS · Shredder)"]
    UI --> PHOTOS["tai-photos (EXIF/RAW/MP4 · WIC dHash · LSH · Rollback)"]
    UI --> APPS["tai-apps (Win32/UWP · Restos · winget · Sleep)"]
    UI --> SYS["tai-system (18+ Tweaks · DNS UDP · DISM/SFC · VSS)"]
    UI --> DRV["tai-drivers (PnP VID:PID · WUA · DriverStore)"]
    UI --> START["tai-startup (StartupApproved 12B · Tasks XML)"]
    UI --> DIAG["tai-diag (PCIe/ASPM · NVMe SMART · Bench · DPC/ISR)"]
```

Documentación adicional:
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- [docs/ROADMAP.md](docs/ROADMAP.md)
- [docs/PLAN_V2.md](docs/PLAN_V2.md)

---

## Seguridad y privacidad

- **Offline por defecto:** La aplicación no envía telemetría ni busca actualizaciones en segundo plano. Solo genera tráfico de red cuando el usuario pulsa *Windows Update*, *Microsoft Update Catalog*, *Buscar actualizaciones (winget)* o *Medir DNS (UDP)*.
- **Cambios reversibles:** Backups `.reg` UTF-16LE con `File::sync_all()`, snapshots JSON en Tweaks y Servicios, Papelera nativa (`FOFX_RECYCLEONDELETE`), cuarentena en la misma unidad y rollback de sesiones en Fotos.
- **Protecciones activas:** Denylist de paquetes UWP críticos, verificación de `HANDLE` en Restart Manager para evitar bloqueos del sistema, bloqueo de `:$DATA` y `::$DATA` en ADS, bloqueo de rutas críticas de Windows y lanzamiento de procesos externos sin privilegios elevados (`spawn_unelevated`).

---

<div align="center">

<img src="assets/tai-soluciones.png" alt="Tai Soluciones" width="56">

**Tai Soluciones** · `taisoluciones@gmail.com` · Licencia [MIT](LICENSE)

</div>
