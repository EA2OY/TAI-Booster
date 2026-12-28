# Plan Maestro de Arquitectura — TAI Booster v2.0

> **Autoría:** Tai Soluciones (`taisoluciones@gmail.com`) · Repositorio: `https://github.com/EA2OY`  
> **Arquitectura validada por:** Gemini Carbon (High)  
> **Restricciones innegociables:** Binario único portable (`+crt-static`, 0 dependencias), Slint 1.19 `renderer-software` (**0 MB VRAM**), 100% offline por defecto (red solo bajo clic explícito en Drivers hacia fuentes oficiales de Microsoft), interfaz limpia **anti-«mil opciones»** (Modo Sencillo vs Modo Técnico).

---

## 1. Arquitectura Modular del Workspace (7 Crates)

Para mantener compilación incremental rápida, testabilidad sin GUI y separar el `main.slint` actual (1.949 líneas) en vistas limpias, el workspace pasa de 3 a **7 crates**:

```text
Proyecto-Process-Clean-REA/
├── Cargo.toml                      # Workspace v2.0.0
└── crates/
    ├── tai-core/                   # [Existente] Procesos, RAM/VRAM, Guardián ISLC 0.5ms, SCM, UAC/unelevated
    ├── tai-diag/                   # [Existente] CPU/Power, SMBIOS RAM, PCIe/ReBAR, NVMe SMART + Benchmark
    ├── tai-clean/                  # [Bloque A] Limpiador Disco, Navegadores Multi-Perfil, Apps y Registro Seguro + Undo .reg
    ├── tai-drivers/                # [Bloque B] Dispositivos Viudos (Code 28/VID:PID), DB Offline, WUA COM, Catálogo MS + PnPUtil
    ├── tai-diskmap/                # [Bloque C] Escáner NTFS Work-Stealing (Anti-MountPoint/Anti-Hydration) + Treemap Plano RGBA8
    ├── tai-startup/                # [Bloque D] Gestor Inicio (Run 64/32, Startup Folders .lnk, Logon Tasks) + StartupApproved 12B
    └── tai-booster/                # Shell GUI Slint 1.19 (0 MB VRAM) modularizado en ui/theme.slint + ui/views/*.slint + src/bridges/*.rs
```

---

## 2. Navegación y UX (Anti-«Mil Opciones»)

Sustituimos la barra superior de pestañas por un **Rail Lateral Izquierdo compacto (`184px`)** agrupado en **3 bloques semánticos**, manteniendo la cabecera superior (`Admin Activo`, `Guardián 0.5ms`, `Modo Sencillo | Modo Técnico`):

- **RENDIMIENTO:** `Memoria y Boost` · `Auto-Lanzador`
- **ALMACENAMIENTO:** `Limpiador Seguro` *(badge GB)* · `Mapa de Disco`
- **SISTEMA Y HARDWARE:** `Inicio de Windows` *(badge activos)* · `Drivers Huérfanos` *(badge solo si hay fallos)* · `Diagnóstico PC` *(puntuación /100)*

| Bloque | Modo Sencillo (1 clic, cero jerga) | Modo Técnico (Control granular completo) |
| :--- | :--- | :--- |
| **A. Limpiador** | 4 Macro-tarjetas Bento (*Temporales Windows* [✓], *Caché segura Navegadores* [✓], *Caché Apps/Shaders* [ ], *Papelera* [ ]) + *Registro Seguro* con botón **Deshacer**. | Árbol por subcategoría, navegador y perfil individual (`Default`, `Profile 1`…), *Cookies/Historial* con aviso, filtro `<60 min` en Temp y visor previo del Registro. |
| **B. Drivers** | Si 0 problemas: *"Todo operativo"* + *Backup de drivers*. Si hay viudos: nombre decodificado offline + botón **Buscar en Windows Update** (aviso explícito de red). | Lista de todos los dispositivos PnP, `Hardware IDs` copiables, código `CM_PROB_*`, **Microsoft Update Catalog** (vía `spawn_unelevated`), instalar `.cab`/`.inf` y re-escanear bus. |
| **C. Mapa Disco** | Selector de unidad + **Treemap SpaceMonger Plano (0 degradados)** con nombres legibles + lista lateral explorador + *Abrir en Explorador* / *Mover a Papelera*. Protecciones anti-mountpoint y anti-hidratación Cloud **activas de fábrica**. | Switches visibles (*Ignorar unidades montadas/Junctions*, *Tamaño físico real sin hidratar Cloud*, *Ocultar placeholders 0 B*), paleta (*Por Carpeta* vs *Por Tipo: destaca `.gguf`/`.safetensors`*) y bloque `[Sistema / VSS]`. |
| **D. Inicio** | Lista limpia con nombre comercial, fabricante, origen y `TaiSwitch` reversible (oculta entradas críticas de Windows). | Ruta/CLI exacta, clave de registro (`WOW6432Node`), fecha de desactivación de `StartupApproved`, toggle entradas de sistema y limpieza de huérfanos con backup `.reg`. |

---

## 3. Salvaguardas Críticas de Seguridad y Casos Borde (Win10/11 LTSC)

### Bloque A — `tai-clean` (Anti-CCleaner + Registro Seguro)
- **Temporales activos:** Ignora archivos modificados en los últimos **60 minutos** en `%TEMP%` y `C:\Windows\Temp`, saltando archivos bloqueados (`ERROR_SHARING_VIOLATION`).
- **Windows Update:** Solo borra `SoftwareDistribution\Download\*` (**JAMÁS** `DataStore.edb`).
- **Papelera:** `SHQueryRecycleBinW` + `SHEmptyRecycleBinW` (desmarcada por defecto).
- **Navegadores (Denylist intocable verificada por test):**
  - *Chromium (Chrome/Edge/Brave/Vivaldi/Opera):* Jamás toca `Login Data*`, `Web Data`, `Bookmarks*`, `Preferences`, `Local Extension Settings` ni **`IndexedDB`** (wallets/extensiones).
  - *Firefox/LibreWolf:* Solo `cache2`, `startupCache`, `shader-cache`, `thumbnails`. **Prohibido tocar `places.sqlite`** (mezcla historial + marcadores), `key4.db` y `logins.json`.
- **Registro Ultra-Seguro:**
  - Solo 6 reglas 100% seguras (`MuiCache`, `AppCompatFlags/Layers`, `FirewallRules` huérfanas, `App Paths` huérfanos, `Uninstall` no-MSI huérfanos, y opcional `MRU` desmarcado). **Prohibido:** `CLSID`, `Interface`, `TypeLib`, `Installer\Products`, `CBS`, `SideBySide`, `Services`, `AppX`.
  - Solo marca una ruta como inexistente si la unidad es **`DRIVE_FIXED` montada ahora mismo** (nunca USB desconectado) y `GetFileAttributesW` devuelve `FILE_NOT_FOUND` / `PATH_NOT_FOUND`.
  - **Backup `.reg` UTF-16LE transaccional obligatorio** (`File::sync_all()`, aborta con 0 cambios si falla) + botón **«Deshacer última limpieza de registro»** (`reg.exe import`).

### Bloque B — `tai-drivers` (Dispositivos Viudos)
- **Decodificación 100% offline:** Cruza `VEN/VID` (~500 fabricantes), `SUBSYS` (OEM placa), `PCI\CC_XXXX` (clase real: SMBus, Wi-Fi, Intel ME, I2C) y ~80 IDs `ACPI\*` clásicos para nombrar dispositivos que Windows muestra como *"Desconocido"*.
- **Windows Update Agent (`IUpdateSearcher`):** Solo bajo clic explícito, en hilo COM MTA con `BeginSearch` + timeout 60 s + botón *Cancelar*. Comprueba antes `wuauserv` para dar un mensaje claro en Win10 LTSC si Windows Update está desactivado.
- **Catálogo de Microsoft + `.cab`/`.inf`:** Abre el Catálogo oficial vía **`spawn_unelevated`** (nunca eleva el navegador!), descomprime `.cab` con `expand.exe`, instala con `pnputil /add-driver ... /subdirs /install` + `/scan-devices` (decodificando CP850) y ofrece **Backup completo de drivers** (`pnputil /export-driver *` + `Restaurar-Drivers.bat`).

### Bloque C — `tai-diskmap` (SpaceMonger Plano + Explorador)
- **Anti-MountPoint sin romper OneDrive:** Usa `FindFirstFileExW(FindExInfoBasic, FIND_FIRST_EX_LARGE_FETCH)` con prefijo `\\?\`. Si `FILE_ATTRIBUTE_REPARSE_POINT`:
  - `IO_REPARSE_TAG_MOUNT_POINT (0xA0000003)` o `IO_REPARSE_TAG_SYMLINK (0xA000000C)` → **NO recursar** (evita escanear discos NTFS montados dentro de carpetas y bucles).
  - `IO_REPARSE_TAG_CLOUD*` (`0x9000*01A`, carpetas reales de OneDrive) → **SÍ entrar**, evaluando sus archivos con **`GetCompressedFileSizeW`** (consulta tamaño físico real en MFT **sin abrir el archivo ni disparar descargas fantasma**: placeholders online = `0 B` reales en disco).
- **Memoria y Rendimiento:** Arena compacta `FsNode` de 40 bytes/nodo (~93 MB para 1,5 M archivos) + nodo sintético `[Sistema / VSS y MFT]` si hay diferencia con `GetDiskFreeSpaceExW`.
- **Render SpaceMonger Plano a 60 FPS (0 MB VRAM):** Algoritmo *Hierarchical Squarified* plano (cabeceras de carpeta de `16px` + bordes nítidos de `1px`, **0 degradados**) rasterizado sobre `SharedPixelBuffer<Rgba8Pixel>` con fuente Segoe UI (`ab_glyph`, ya en `Cargo.lock`) en <4 ms + overlay reactivo Slint de hover/selección en `<2 µs` + **Mover a Papelera** (`SHFileOperationW` `FOF_ALLOWUNDO`) con poda en memoria sin re-escanear.

### Bloque D — `tai-startup` (Inicio de Windows Reversible)
- Escanea `HKCU\...\Run`, `HKLM\...\Run` (64 y `WOW6432Node`), `FOLDERID_Startup` / `FOLDERID_CommonStartup` (resolviendo `.lnk` vía `IShellLinkW` sin `Resolve` para no bloquear con NAS desconectados) y Tareas Programadas de terceros (`Logon`/`Boot`).
- Deshabilitación **100% compatible con `taskmgr.exe`** escribiendo el bloque exacto de **12 bytes** en `StartupApproved` (`0x03` + `FILETIME` 8B para deshabilitar; `0x02` + 8 ceros para habilitar, limpiando también bloqueos sombra en `HKCU` al habilitar entradas `HKLM`).

---

## 4. Plan de Implementación en 4 Fases Ejecutables en Bloque

1. **Fase 1 — Refactor Modular UI (Rail Lateral) + Bloque D (`tai-startup`):**
   - Modularizar `ui/theme.slint`, `ui/views/*.slint`, implantar Rail Lateral de `184px` y construir `crates/tai-startup` + vista *Inicio de Windows* + tests unitarios.
2. **Fase 2 — Bloque A (`tai-clean` + Backup/Rollback `.reg`):**
   - Construir `crates/tai-clean` (temporales, navegadores multi-perfil, Papelera, 6 reglas seguras de registro, backup/undo `.reg` UTF-16LE) + vista *Limpiador Seguro* + tests reales de rollback.
3. **Fase 3 — Bloque B (`tai-drivers`):**
   - Construir `crates/tai-drivers` (SetupAPI/CfgMgr32, DB offline PCI/USB/OEM/ACPI, WUA COM asíncrono, Catálogo MS unelevated, instalador `.cab`/`.inf`, backup `pnputil`) + vista *Drivers Huérfanos* + badge en Rail + tests.
4. **Fase 4 — Bloque C (`tai-diskmap`) + Cierre Release v2.0:**
   - Construir `crates/tai-diskmap` (escáner paralelo anti-mountpoint / anti-hidratación Cloud + Treemap Plano `ab_glyph` RGBA8 + Split View + Papelera) + vista *Mapa de Disco* + compilación final `+crt-static` v2.0 + paquete `.zip`.
