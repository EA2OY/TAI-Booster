<div align="center">

<img src="docs/img/banner.svg" alt="TAI Booster 3.1 — Suite nativa de optimización, limpieza Pro, disco, fotos y diagnóstico para Windows" width="100%">

<br><br>

# TAI Booster · 3.1 Final Release

**Un solo `.exe` portable en Rust puro que deja tu Windows 10/11 limpio, ligero y listo para exprimir modelos de IA local (`Strata`, `llama.cpp`, `Ollama`, `ComfyUI`) o gaming exigente — sin instaladores, sin telemetría, sin dependencias y consumiendo 0 MB de VRAM.**

<br>

[![Descargar Última Versión](https://img.shields.io/badge/Descargar-v3.1%20Win64%20Portable-0EA5E9?style=for-the-badge&logo=windows&logoColor=white)](https://github.com/EA2OY/TAI-Booster/releases/latest)
[![Código Fuente](https://img.shields.io/badge/100%25%20Rust-10%20Crates-F59E0B?style=for-the-badge&logo=rust&logoColor=white)](crates/)
[![Arquitectura](https://img.shields.io/badge/Arquitectura-Docs-10B981?style=for-the-badge&logo=readthedocs&logoColor=white)](docs/ARCHITECTURE.md)

[![VRAM: 0 MB](https://img.shields.io/badge/UI%20VRAM-0%20MB%20(Software%20Renderer)-10B981?style=flat-square)](#por-qué-tai-booster)
[![CRT Estático](https://img.shields.io/badge/CRT-Estático%20(Sin%20VCRUNTIME140)-0284C7?style=flat-square)](#portabilidad-y-requisitos)
[![Privacidad: 100% Offline](https://img.shields.io/badge/Privacidad-100%25%20Offline%20por%20defecto-6366F1?style=flat-square)](#seguridad-y-privacidad)
[![Licencia MIT](https://img.shields.io/badge/Licencia-MIT-334155?style=flat-square)](LICENSE)

[Por qué TAI Booster](#por-qué-tai-booster) · [Los 9 Módulos](#los-9-módulos-de-tai-booster-31) · [Novedades 3.1 (Fotos Pro)](#5-fotos-y-media-pro-tai-photos--nuevo-en-31) · [Descarga](#descarga-e-instalación) · [Compilar](#compilar-desde-el-código-fuente) · [Arquitectura](#arquitectura) · [Privacidad](#seguridad-y-privacidad)

</div>

---

> [!TIP]
> **Pensado para IA Local y PCs reales:** Cuando cargas un modelo GGUF grande repartido entre RAM y VRAM, cada gigabyte ocupado por bloatware o caché huérfana cuenta — y una interfaz Electron o GPU-acelerada te robaría 300–600 MB de VRAM justo cuando más la necesitas. **TAI Booster renderiza su interfaz 100% en CPU (`0 MB VRAM`)** y libera RAM a nivel de kernel en dos pasadas antes de lanzar tu aplicación o juego.

---

## Por qué TAI Booster

Muchas utilidades clásicas de Windows se han vuelto pesadas, cerradas, llenas de anuncios/telemetría o requieren instalar 8 programas distintos para mantener un equipo a punto. **TAI Booster** unifica lo mejor de todas ellas en un **único ejecutable nativo auditado y de código abierto**:

| Necesidad habitual | Alternativas clásicas | En **TAI Booster 3.1** |
| :--- | :--- | :--- |
| Liberar RAM/VRAM al límite | Process Clean, Mem Reduct, ISLC | **Motor de 2 pasadas de kernel** + Guardián ISLC 0.5 ms + Modal de exclusiones 2-Zonas |
| Limpiar temporales y registro | CCleaner Pro | **28+ categorías granulares**, vista previa archivo-por-archivo y Registro con backup `.reg` obligatorio |
| Ver qué llena el disco | SpaceMonger, WinDirStat | **Mapa plano 1:1 HiDPI sin degradados**, clic derecho, anti-mountpoints NTFS y cero hidratación OneDrive |
| Organizar y deduplicar fotos | KachoFotos, DigiKam + ExifTool | **«Fotos y Media Pro»** en Rust puro + WIC nativo (0 `exiftool.exe`), `dHash`, Rollback y Limpieza Diferida |
| Desinstalar y cazar restos | Revo Uninstaller, Autoruns | **Desinstalador Win32 + UWP anti-brick**, Cazador de Restos, Inicio reversible y `winget` en streaming |
| Limpiar drivers antiguos / viudos | RAPR (DriverStore Explorer) | **Drivers Viudos PnP (`VID:PID`)** + **Limpiador DriverStore** con verificación SetupAPI DCH |
| Diagnóstico HW y latencia | GPU-Z, CrystalDiskMark, LatencyMon | **PCIe Root Port/ASPM/ReBAR**, SMART NVMe Log `0x02`, Benchmark 4MB/4K sin caché y monitor **DPC/ISR** |

---

## Los 9 Módulos de TAI Booster 3.1

Además de los 9 módulos principales, toda la suite comparte una **Capa Transversal de Feedback en Vivo**: barra de progreso con ruta exacta y botón **Cancelar**, franja comparativa **Antes / Después** con botón **Copiar reporte**, **Consola de Actividad** en hora local y el **Inspector de Archivos Bloqueados (Restart Manager)** con botón directo *«¿Quién lo bloquea?»*.

### 1. Optimizador RAM / VRAM + Modo Sencillo y Técnico
- **Limpieza en 2 pasadas de kernel:** Vacía Working Sets, System File Cache, Modified Page List y Standby List, con opción de **Liberación Máxima** (incluye reinicio limpio de `explorer.exe`).
- **Modal 2-Zonas Inteligente:** Detecta automáticamente servicios activos que quizá quieras conservar — **VPNs** (Tailscale, WireGuard, OpenVPN, NordVPN, Mullvad, Proton, Zerotier...), **acceso remoto** (AnyDesk, TeamViewer, RustDesk, Parsec, Chrome Remote Desktop), **servidores de vídeo/transcodificación** (`ffmpeg`/`tdarr`, Plex, Jellyfin, Kodi, suite `*arr`), **audio dedicado** (SteelSeries GG, Voicemeeter, Sonar...), **monitores FPS** (MSI Afterburner, RTSS, HWiNFO) y **comunicación** (Discord, Telegram, WhatsApp) — con botón **Recordar preferencias**.
- **Guardián ISLC (0.5 ms):** Mantiene la resolución del temporizador de Windows y purga Standby automáticamente al cruzar tu umbral.
- **Purga Granular de 4 listas + Commit Charge + Modo Eco:** Control fino por proceso (E-Cores + prioridad Baja) y cálculo real de RAM/VRAM liberada por aplicación en la lista blanca.

### 2. Modo Lanzador Pro (Auto-Boost + CPU Sets)
- Lanza cualquier juego o motor de IA local tras aplicar una limpieza automática y **restaura tu sesión al cerrarlo** (vía *Job Object* con botón *«Finalizar espera y restaurar ya»*).
- **Políticas CPU Sets (`SetProcessDefaultCpuSets`):** `Automático`, `Solo P-Cores`, `Preferir CCD0 (Ryzen X3D)` y `Solo E-Cores`.
- Hasta **8 Presets Rápidos** guardados en `config.toml` y ejecución sin elevar privilegios (`spawn_unelevated`) heredando el token normal de usuario.

### 3. Limpiador Pro de Disco y Registro
- **28+ Categorías siempre visibles:** Temporales de Windows, Windows Update, Delivery Optimization, WER/Minidumps, `MEMORY.DMP`, Logs >24h, cachés de Miniaturas/Iconos/Fuentes, Prefetch >30d, extractores `C:\NVIDIA`/`C:\AMD`, Portapapeles, perfiles múltiples de navegadores (Chrome, Edge, Brave, Vivaldi, Opera/GX, Firefox, LibreWolf), Discord, VS Code/Cursor, Steam/Spotify, `pip`/`uv`, HuggingFace `.locks`/`.incomplete`, PyTorch/Triton/CUDA, Shaders GPU y Papelera.
- **Vista Previa Archivo-por-Archivo + Exclusiones:** Audita cada archivo antes de borrar, excluye rutas en 1 clic e inspecciona informes post-limpieza por categoría.
- **Registro Ultraseguro (11 reglas):** Verificación estricta en discos locales (`DRIVE_FIXED`), copia de seguridad `.reg` UTF-16LE obligatoria con `File::sync_all()` e historial de restauración por fecha.
- **Limpiador de Accesos Directos Rotos (`.lnk`):** Escáner COM `IShellLinkW` compatible con redirección OneDrive (`SHGetKnownFolderPath`).

### 4. Mapa de Disco Plano (SpaceMonger Pro) y Herramientas de Archivos
- **Treemap 100% plano HiDPI (`ab_glyph`):** Sin degradados confusos, nombres legibles, zoom con rueda del ratón, clic derecho contextual y protección automática frente a **puntos de montaje NTFS** y **archivos en la nube OneDrive** (usa `GetCompressedFileSizeW` sin descargar nada).
- **Top 100 Archivos Gigantes y Desglose por Tipo:** Filtros por tamaño (>100 MB / >500 MB / >1 GB) y antigüedad (+90 días / +1 año) con salto directo al mapa.
- **Buscador de Duplicados (3 fases BLAKE2b-256 en Rust puro):** Tamaño → 4 KB inicio+fin → BLAKE2b-256 paralelo (`rayon`), protegiendo siempre el original.
- **Limpiador de Vacíos Seguro** (protege `.git`, `.hg`, `.svn`, `node_modules`, `.gitkeep`, `__init__.py`, `py.typed`, `desktop.ini`), **Escáner de Flujos Ocultos NTFS (ADS)** y **Triturador Seguro SSD-Aware** (`BCryptGenRandom` + flush + renombrado MFT).

### 5. Fotos y Media Pro (`tai-photos`) — Nuevo en 3.1
Evolución completa en Rust puro para domar bibliotecas de **100.000+ fotos y vídeos** sin depender de `exiftool.exe` ni librerías C externas:
- **19 formatos de foto + 6 de vídeo:** JPG, PNG, HEIC/HEIF, WebP, RAW (`CR2`, `CR3`, `NEF`, `ARW`, `DNG`, `ORF`, `RW2`...) y `MP4`/`MOV`/`AVI`/`MKV`/`M4V`/`3GP`.
- **Parser binario nativo:** Lee EXIF (JPEG `APP1` y TIFF/RAW `II`/`MM`), ISO BMFF (`MP4`/`MOV` `moov→mvhd`), sidecars `.picasa.ini` y Google Takeout `.json`, y extrae fechas desde nombres de archivo.
- **Deduplicación Exacta + Similitud Visual Segura (`dHash ≤ 3`):** Decodificación nativa vía **Windows Imaging Component (`IWICImagingFactory`)** con agrupación LSH `4×16-bit`. Los duplicados visuales **nunca** se mezclan con los exactos ni se eliminan sin aprobación manual expresa.
- **Dos Modos de Trabajo Blindados:**
  - **Modo A — Consolidar en Destino (Solo Lectura en Orígenes):** Copia con verificación BLAKE2b post-copia, comprobación previa de espacio libre (`GetDiskFreeSpaceExW`), resolución sin colisiones `_{hash8}` (nunca `_v1`/`_v2`) y 4 plantillas de organización (incluyendo *Preservación Inteligente de Carpetas con Nombre* como `2024_Vacaciones_Japon`).
  - **Modo B — Limpiar In-Situ:** Envía duplicados a la Papelera (`FOFX_RECYCLEONDELETE`) o a una Cuarentena atómica en el mismo disco (`<Unidad>:\_TAI_PhotoQuarantine\`).
- **8 Reglas de Conservación + Smart Merge + Reparación de Fechas (±15 vecinos):** Prioriza resolución, RAW, ruta más corta, palabras clave prioritarias o selección manual con **Vista Previa Lado a Lado** (miniaturas RGBA8 en CPU).
- **Caché Incremental Atómica por Disco + Sesiones, Rollback y Limpieza Diferida:** Re-escaneos casi instantáneos, informes **CSV y HTML**, **Deshacer Sesión (Rollback)** y **Limpieza Diferida de Originales** tras triple verificación (existencia + tamaño + hash BLAKE2b en destino).

### 6. Hub de Software y Arranque
- **Gestor de Inicio Reversible:** `HKCU`/`HKLM Run`, carpetas de Inicio y Tareas Programadas vía `StartupApproved` (12 bytes) + backup XML.
- **Desinstalador Win32 + UWP Anti-Brick + Cazador de Restos:** Detecta carpetas residuales en AppData/ProgramData enviándolas a Papelera y bloquea la eliminación accidental de paquetes críticos de Windows.
- **Actualizador `winget` bajo demanda** con streaming en consola, **Gestor de Menú Contextual** (`Shell Extensions\Blocked`), **Servicios de Terceros en Modo Sleep** (con snapshot de restauración) y **Visor de Extensiones de Navegadores** multi-perfil.

### 7. Hub de Sistema, Red y Tweaks
- **18+ Tweaks Reversibles:** Privacidad, telemetría, publicidad, Bing, Widgets, Copilot, `hiberfil.sys` (muestra GB reales), ratón 1:1, GameDVR, HAGS, MMCSS y NetThrottling — con snapshot JSON para restaurar el estado exacto.
- **Benchmark DNS Real (UDP RFC 1035 en Rust puro):** Mide Cloudflare, Google, Quad9, AdGuard y OpenDNS, aplica por adaptador y permite volver a DHCP, además de **Flush DNS**, **Reset Winsock/IP** y toggle reversible de **Nagle**.
- **Reparación de Windows y VSS:** `DISM` WinSxS / RestoreHealth, `sfc /scannow` (decodificador dual UTF-16LE/OEM), reconstrucción de Caché de Iconos, limpieza de `C:\Windows.old` y creación/gestión de **Puntos de Restauración VSS** (`SRSetRestorePointW`).

### 8. Centro de Drivers (Viudos PnP + DriverStore RAPR)
- **Drivers Viudos 100% Offline:** Detecta dispositivos con error/Código 28, decodifica `VID:PID`/`SUBSYS`/`ACPI`, permite búsqueda bajo demanda en Windows Update o Microsoft Update Catalog (sin elevar), instala `.cab`/`.inf`/`.zip` y genera un **Backup completo con `Restaurar-Drivers.bat`**.
- **Limpiador de DriverStore (estilo RAPR):** Cruza `pnputil /enum-drivers` con SetupAPI (`DEVPKEY_Device_DriverInfPath` + `DEVPKEY_Device_DriverExtendedInfs` DCH) para eliminar únicamente versiones antiguas sin uso y sin `/force`.

### 9. Diagnóstico PC (Hardware + SMART NVMe + Latencia DPC/ISR)
- **Salud Hardware y Guía IA Local (GGUF):** Analiza CPU/Plan de energía (detecta límites de Turbo y topología híbrida/Ryzen X3D), RAM SMBIOS, enlace real **GPU PCIe Root Port / ASPM / ReBAR**, y calcula cuántos parámetros Q4 caben en VRAM y en modo híbrido RAM+VRAM.
- **Benchmark SSD sin caché (4 MB secuencial + 4K aleatorio)** + **Tarjeta SMART NVMe Log Page `0x02`** (vida restante %, TBW, horas de encendido, temperatura y errores de medios).
- **Monitor en Vivo de Latencia DPC / ISR** a 1 Hz vía contadores PDH.

---

## Descarga e Instalación

1. Ve a la página de [**Última Release (v3.1.0)**](https://github.com/EA2OY/TAI-Booster/releases/latest).
2. Descarga **`TAI-Booster-3.1-Final-Release-Win64.zip`** (o directamente **`TAI-Booster.exe`**).
3. Descomprime donde quieras (escritorio, USB, carpeta de utilidades) y ejecuta **`TAI-Booster.exe`**.
   - Solicitará elevación UAC automáticamente para poder consultar hardware, purgar listas de memoria de kernel y administrar servicios/drivers.
   - Si quieres verificar integridad antes de abrirlo:
     ```powershell
     Get-FileHash .\TAI-Booster.exe -Algorithm SHA256
     ```

### Portabilidad y Requisitos
- **Sistema Operativo:** Windows 10 / Windows 11 x64 — funciona en **Home, Pro, Enterprise, IoT, LTSC y Server**, incluso recién instalados.
- **Cero dependencias externas:** Enlazado con CRT estático (`+crt-static` → sin `VCRUNTIME140.dll` ni `MSVCP140.dll`), sin `.NET`, sin WebView2 y sin `exiftool.exe`.

---

## Compilar desde el Código Fuente

Requisitos: **Rust** (toolchain `x86_64-pc-windows-msvc`) y **Build Tools de Visual Studio** (C++ Desktop / Windows SDK).

```powershell
# 1. Clonar el repositorio
git clone https://github.com/EA2OY/TAI-Booster.git
cd TAI-Booster

# 2. Ejecutar la suite completa de tests unitarios (9 crates del motor)
cargo test -p tai-core -p tai-diag -p tai-startup -p tai-clean -p tai-drivers -p tai-diskmap -p tai-apps -p tai-system -p tai-photos

# 3. Compilar el binario Release portable con CRT estático (configurado en .cargo/config.toml)
cargo build --release --target x86_64-pc-windows-msvc -p tai-booster
```

El ejecutable final se genera en `target\x86_64-pc-windows-msvc\release\tai-booster.exe`.

---

## Arquitectura

El proyecto está organizado como un workspace de **10 crates en Rust puro** + interfaz declarativa **Slint 1.9 (`renderer-software`)**:

```mermaid
flowchart LR
    UI["tai-booster (Slint 1.9 · 0 MB VRAM · 9 Bridges)"]
    UI --> CORE["tai-core (RAM/VRAM · ISLC · CPU Sets · Locksmith)"]
    UI --> CLEAN["tai-clean (28+ Cat · Registro .reg · .lnk)"]
    UI --> DISK["tai-diskmap (SpaceMonger 1:1 · BLAKE2b · ADS · Shredder)"]
    UI --> PHOTOS["tai-photos (EXIF/RAW/MP4 · WIC dHash · LSH · Rollback)"]
    UI --> APPS["tai-apps (Win32/UWP · Revo · winget · Sleep)"]
    UI --> SYS["tai-system (18+ Tweaks · DNS UDP · DISM/SFC · VSS)"]
    UI --> DRV["tai-drivers (PnP VID:PID · WUA · DriverStore RAPR)"]
    UI --> START["tai-startup (StartupApproved 12B · Tasks XML)"]
    UI --> DIAG["tai-diag (PCIe/ASPM · NVMe SMART · Bench · DPC/ISR)"]
```

<details>
<summary><strong>Ver documentación técnica y hoja de ruta</strong></summary>

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — Detalle de los 10 crates y principios de seguridad.
- [docs/ROADMAP.md](docs/ROADMAP.md) — Evolución histórica desde v1.0 hasta v3.1 Final Release.
- [docs/PLAN_V2.md](docs/PLAN_V2.md) — Plan maestro técnico de expansión modular.

</details>

---

## Seguridad y Privacidad

> [!IMPORTANT]
> **100% Offline por defecto y Cero Telemetría.** TAI Booster **nunca** se conecta a Internet en segundo plano ni busca actualizaciones automáticamente. Solo realiza tráfico de red cuando tú pulsas explícitamente *Buscar en Windows Update*, *Abrir Microsoft Update Catalog*, *Buscar actualizaciones (winget)* o *Medir DNS (UDP)*.

- **Reversibilidad primero:** Backups `.reg` UTF-16LE con `File::sync_all()`, snapshots JSON en Tweaks y Servicios Sleep, Papelera nativa (`FOFX_RECYCLEONDELETE`), Cuarentena atómica y Rollback en Fotos Pro.
- **Protecciones anti-brick:** Denylist de paquetes UWP críticos, protección anti-BSOD por `HANDLE` en Locksmith, bloqueo de `:$DATA`/`::$DATA` en ADS, rutas críticas del sistema bloqueadas y separación estricta de privilegios (`spawn_unelevated`).

---

<div align="center">

<img src="assets/tai-soluciones.png" alt="Tai Soluciones" width="56">

**Desarrollado por Tai Soluciones**  
`taisoluciones@gmail.com` · Licencia [MIT](LICENSE)

</div>
