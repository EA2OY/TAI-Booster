# Arquitectura de TAI Booster v3.1

Suite nativa de 10 crates escrita íntegramente en **Rust puro** + **Slint 1.9 (`renderer-software`, 0 MB VRAM)** compilada con CRT estático (`+crt-static`) para máxima portabilidad en cualquier Windows 10/11 x64 (incluyendo LTSC/IoT recién instalado), con **cero dependencias C/ASM** y **cero binarios externos** (sin `exiftool.exe`).

## Estructura del Workspace (10 Crates)

```
crates/
├── tai-core/       # Motor RAM/VRAM, purga granular (WorkingSets/SysCache/Modified/Standby), CommitCharge, CPU Sets, Restart Manager Locksmith, SCM, UAC unelevated, Guardian ISLC 0.5ms, config.toml
├── tai-diag/       # Diagnóstico HW: CPU/Power API, SMBIOS Type 3/17 RAM, GPU PCIe Root Port/ASPM/ReBAR, NVMe SMART Log 0x02, Benchmark 4MB/4K sin caché, Monitor DPC/ISR (PDH)
├── tai-startup/    # Gestor de Inicio Windows (HKCU/HKLM Run, Startup Folders, Logon Tasks) vía StartupApproved 12 bytes + XML backup
├── tai-clean/      # Limpiador Pro 28+ cat. con progreso/cancelación, Preview archivo-por-archivo, DetailedCleanReport, Registro 11 reglas + historial .reg, Exclusiones/Inclusiones, Accesos rotos .lnk (IShellLinkW + KnownFolders)
├── tai-drivers/    # PnP offline (Código 28/error), BD VID:PID/OEM/ACPI, WUA bajo demanda, Catalog unelevated, pnputil + backup, DriverStore RAPR (SetupAPI InfPath + ExtendedInfs DCH)
├── tai-diskmap/    # SpaceMonger Pro 1:1 HiDPI (rayon + ab_glyph), Top 100 y Categorías, Duplicados 3 fases BLAKE2b-256 puro (RFC 7693), Vacíos seguros, ADS NTFS, Shredder SSD-aware (BCryptGenRandom), IFileOperation FOFX_RECYCLEONDELETE
├── tai-photos/     # Fotos y Media Pro: EXIF binario JPEG/TIFF/RAW + ISO BMFF MP4/MOV + .picasa.ini/Takeout JSON, WIC nativo (dHash 64-bit + miniaturas RGBA8 0 MB VRAM), LSH 4×16-bit, caché incremental atómica por disco, reparación ±15 vecinos, 8 reglas + Smart Merge, Consolidar Solo-Lectura / In-Situ, CSV/HTML, Rollback y Limpieza Diferida triplemente verificada
├── tai-apps/       # Desinstalador Win32 (CreateProcessW/ShellExecuteExW) + UWP anti-brick, Cazador de Restos Revo, Actualizador winget streaming, Menú Contextual (Shell Extensions\Blocked), Servicios Sleep (SCM), Visor Extensiones Navegador
├── tai-system/     # 18+ Tweaks reversibles + JSON snapshot, Benchmark DNS UDP (RFC 1035) + netsh/DHCP, Kit de Red (dnsapi Flush/Winsock/Nagle), Reparación SO (DISM/SFC dual UTF-16LE+OEM/IconCache/Windows.old), Puntos VSS (SRSetRestorePointW)
└── tai-booster/    # Binario ejecutable Slint: NavRail 9 secciones + SubTabBar, 9 global bridges (ui/globals.slint), RichProgressBanner + BeforeAfterSummaryStrip + LiveActivityConsole + LocksmithModal
```

## Principios de Ingeniería y Seguridad
1. **0 MB VRAM:** `slint` usa `renderer-software` y `tai-diskmap` rasteriza el Treemap 100% plano en CPU (`ab_glyph` + `SharedPixelBuffer<Rgba8Pixel>`).
2. **Cero dependencias externas (`+crt-static`):** `.cargo/config.toml` enlaza CRT estático; sin `VCRUNTIME140.dll` ni `MSVCP140.dll`.
3. **Separación de privilegios (`spawn_unelevated`):** Navegadores, Explorador y programas del Modo Lanzador heredan el token normal de usuario de `explorer.exe` (`PROC_THREAD_ATTRIBUTE_PARENT_PROCESS`).
4. **Offline por defecto:** Cero telemetría y cero tráfico de red en segundo plano.
5. **Reversibilidad y anti-brick:** Backups `.reg` UTF-16LE con `File::sync_all()`, snapshots JSON de Tweaks y Servicios Sleep, `FOFX_RECYCLEONDELETE` en Papelera, protección anti-BSOD por `HANDLE` en Locksmith, bloqueo de `:$DATA`/`::$DATA` en ADS, y denylist anti-brick para paquetes UWP críticos.
