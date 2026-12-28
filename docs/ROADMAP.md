# Roadmap — TAI Booster (Tai Soluciones)

## v1.0 Final Release (Completado)
- [x] Motor `tai-core`: Limpieza RAM/VRAM en 2 pasadas de kernel, lista blanca, Guardián ISLC + timer 0.5 ms, Modal 2-Zonas de Liberación Máxima, Lanzador Auto-Boost con Job Object.
- [x] Motor `tai-diag`: Diagnóstico completo CPU/Energía (Ryzen X3D, batería), RAM SMBIOS, GPU PCIe Root Port + ASPM + ReBAR, NVMe/RAID SMART + benchmark sin caché + Guía IA GGUF.
- [x] Portabilidad total `+crt-static` y `renderer-software` (0 MB VRAM).

## v2.0 Final Release (Completado)
- [x] `tai-startup`: Gestor de Inicio Windows reversible (`StartupApproved` 12 bytes + Tareas Programadas).
- [x] `tai-clean`: Limpiador Seguro multi-perfil + Registro ultraseguro con backup `.reg` UTF-16LE y Deshacer 1 clic.
- [x] `tai-drivers`: Asistente de Drivers Viudos (`VID:PID` offline, WUA bajo demanda, Catalog, `.cab`/`.inf`, Backup + `Restaurar-Drivers.bat`).
- [x] `tai-diskmap`: Mapa de Disco plano SpaceMonger Pro 1:1 HiDPI + Explorador sincronizado + menú contextual + anti-mountpoints NTFS + anti-hidratación Cloud.

## v3.0 Final Release (Completado y Auditado por Gemini Carbon)
- [x] **Capa de Feedback Estilo CCleaner Pro:** Barra de progreso en vivo con ruta actual y Cancelar, franja Antes/Después con Copiar reporte, Consola de Actividad acoplada en hora local y Modal Inspector de Bloqueos (Restart Manager).
- [x] **Limpieza Pro (28+ categorías + 11 reglas Registro):** Vista previa archivo-por-archivo, informe post-limpieza por categoría, historial de backups `.reg`, exclusiones/inclusiones personalizadas y limpiador de accesos directos rotos `.lnk` (compatible OneDrive).
- [x] **Herramientas de Disco Pro:** Top 100 archivos gigantes + desglose por tipo, buscador de duplicados 3 fases BLAKE2b en Rust puro, limpiador de vacíos seguro (`.git`/PEP 561 protected), escáner ADS NTFS y triturador seguro SSD-aware.
- [x] **Hub de Software:** Desinstalador Win32 (`CreateProcessW`)+UWP anti-brick + Cazador de Restos Revo, Actualizador `winget` con streaming, Gestor de Menú Contextual reversible, Servicios de Terceros en Modo Sleep y Visor de Extensiones de Navegadores.
- [x] **Hub de Sistema y Red:** 18+ Tweaks reversibles + snapshot JSON, Benchmark DNS UDP (RFC 1035) + `netsh`/DHCP, Kit de Red (Flush DNS / Winsock / Nagle), Reparación SO (DISM/SFC UTF-16LE+OEM/IconCache/Explorer/`Windows.old`) y Puntos de Restauración VSS.
- [x] **Centro de Drivers y Diagnóstico Pro:** Limpiador DriverStore estilo RAPR (SetupAPI + DCH ExtendedInfs), Purga Granular de 4 listas RAM + Commit Charge, CPU Sets + Presets Rápidos + Modo Eco, Tarjeta SMART NVMe Log `0x02` y Monitor de Latencia DPC/ISR en vivo.

## v3.1 Final Release (Completado)
- [x] **Fotos y Media Pro (`tai-photos`):** Evolución 100% Rust puro de KachoFotos integrada como sección dedicada en el NavRail (`active-tab == 4`), con parser binario EXIF/TIFF/RAW/MP4/MOV, sidecars `.picasa.ini`/Takeout JSON, WIC nativo (dHash 64-bit + miniaturas RGBA8 0 MB VRAM), LSH 4×16-bit, caché incremental por disco, 8 reglas de conservación + Smart Merge + reparación de fechas ±15 vecinos, Modo Consolidar Solo-Lectura / Modo In-Situ, Vista Previa Lado a Lado, exportación CSV/HTML, Rollback de sesiones y Limpieza Diferida triplemente verificada.
