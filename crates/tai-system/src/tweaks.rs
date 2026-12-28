//! Panel Reversible de 18+ Tweaks reales de Privacidad, Telemetría y Rendimiento Gaming/IA.
//! Lee el estado real del Registro / `hiberfil.sys` / `SystemParametersInfoW` y guarda un snapshot JSON
//! del estado original antes del primer cambio para restaurar en 1 clic.

use std::collections::HashMap;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;

use serde::{Deserialize, Serialize};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TweakCategory {
    Privacy,
    GamingAi,
    StorageUi,
}

impl TweakCategory {
    pub fn label(self) -> &'static str {
        match self {
            Self::Privacy => "Privacidad y Telemetría",
            Self::GamingAi => "Gaming e IA Local",
            Self::StorageUi => "Espacio y Sistema",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TweakState {
    pub id: String,
    pub category: TweakCategory,
    pub title: String,
    pub description: String,
    pub badge: String,
    pub enabled: bool, // true = optimization/privacy tweak is APPLIED
    pub requires_reboot: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum OrigRegVal {
    Dword(u32),
    NotPresent,
    Bool(bool),
}

fn snapshot_path() -> PathBuf {
    let base = std::env::var("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir());
    let dir = base.join("TaiSoluciones").join("TAI-Booster");
    let _ = std::fs::create_dir_all(&dir);
    dir.join("tweaks_original_snapshot.json")
}

fn load_snapshot() -> HashMap<String, OrigRegVal> {
    std::fs::read_to_string(snapshot_path())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_snapshot(map: &HashMap<String, OrigRegVal>) {
    if let Ok(txt) = serde_json::to_string_pretty(map) {
        let _ = std::fs::write(snapshot_path(), txt);
    }
}

#[cfg(windows)]
fn read_dword(hklm: bool, sub: &str, name: &str) -> Option<u32> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegGetValueW, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD,
    };
    let root = if hklm { HKEY_LOCAL_MACHINE } else { HKEY_CURRENT_USER };
    let sub_w: Vec<u16> = sub.encode_utf16().chain(Some(0)).collect();
    let val_w: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    let mut data = 0u32;
    let mut len = 4u32;
    unsafe {
        if RegGetValueW(
            root,
            PCWSTR(sub_w.as_ptr()),
            PCWSTR(val_w.as_ptr()),
            RRF_RT_REG_DWORD,
            None,
            Some(&mut data as *mut u32 as *mut _),
            Some(&mut len),
        )
        .is_ok()
        {
            Some(data)
        } else {
            None
        }
    }
}

#[cfg(windows)]
fn write_dword(hklm: bool, sub: &str, name: &str, value: u32) -> Result<(), String> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
        KEY_SET_VALUE, KEY_WOW64_64KEY, REG_DWORD, REG_OPTION_NON_VOLATILE,
    };
    let root = if hklm { HKEY_LOCAL_MACHINE } else { HKEY_CURRENT_USER };
    let sub_w: Vec<u16> = sub.encode_utf16().chain(Some(0)).collect();
    let val_w: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    unsafe {
        let mut hkey = HKEY::default();
        RegCreateKeyExW(
            root,
            PCWSTR(sub_w.as_ptr()),
            0,
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE | KEY_WOW64_64KEY,
            None,
            &mut hkey,
            None,
        )
        .ok()
        .map_err(|e| format!("RegCreateKeyExW falló ({}): {e}", sub))?;
        let bytes = value.to_le_bytes();
        let res = RegSetValueExW(hkey, PCWSTR(val_w.as_ptr()), 0, REG_DWORD, Some(&bytes)).ok();
        let _ = RegCloseKey(hkey);
        res.map_err(|e| format!("RegSetValueExW falló ({}): {e}", name))
    }
}

#[cfg(windows)]
fn delete_reg_value(hklm: bool, sub: &str, name: &str) {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegDeleteValueW, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
        KEY_SET_VALUE, KEY_WOW64_64KEY,
    };
    let root = if hklm { HKEY_LOCAL_MACHINE } else { HKEY_CURRENT_USER };
    let sub_w: Vec<u16> = sub.encode_utf16().chain(Some(0)).collect();
    let val_w: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(
            root,
            PCWSTR(sub_w.as_ptr()),
            0,
            KEY_SET_VALUE | KEY_WOW64_64KEY,
            &mut hkey,
        )
        .is_ok()
        {
            let _ = RegDeleteValueW(hkey, PCWSTR(val_w.as_ptr()));
            let _ = RegCloseKey(hkey);
        }
    }
}

/// Reads the real physical size of `C:\hiberfil.sys` via `FindFirstFileW` (works even while kernel locks it!).
#[cfg(windows)]
fn query_hiberfil_bytes() -> u64 {
    use windows::core::w;
    use windows::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows::Win32::Storage::FileSystem::{FindClose, FindFirstFileW, WIN32_FIND_DATAW};

    unsafe {
        let mut data = WIN32_FIND_DATAW::default();
        let Ok(h) = FindFirstFileW(w!(r"C:\hiberfil.sys"), &mut data) else {
            return 0;
        };
        if h != INVALID_HANDLE_VALUE {
            let _ = FindClose(h);
            ((data.nFileSizeHigh as u64) << 32) | (data.nFileSizeLow as u64)
        } else {
            0
        }
    }
}

#[cfg(windows)]
fn is_mouse_accel_disabled() -> bool {
    use windows::Win32::UI::WindowsAndMessaging::{SystemParametersInfoW, SPI_GETMOUSE, SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS};
    let mut params = [0i32; 3];
    let ok = unsafe {
        SystemParametersInfoW(
            SPI_GETMOUSE,
            0,
            Some(params.as_mut_ptr() as *mut _),
            SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0),
        )
        .is_ok()
    };
    ok && params[2] == 0
}

#[cfg(windows)]
fn set_mouse_accel_disabled(disable: bool) -> Result<(), String> {
    use windows::Win32::UI::WindowsAndMessaging::{
        SystemParametersInfoW, SPIF_SENDCHANGE, SPIF_UPDATEINIFILE, SPI_GETMOUSE, SPI_SETMOUSE,
        SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS,
    };
    let mut params = [0i32; 3];
    unsafe {
        let _ = SystemParametersInfoW(
            SPI_GETMOUSE,
            0,
            Some(params.as_mut_ptr() as *mut _),
            SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0),
        );
        if disable {
            params = [0, 0, 0];
        } else {
            // Standard Windows default mouse acceleration thresholds [6, 10, 1]
            params = [6, 10, 1];
        }
        SystemParametersInfoW(
            SPI_SETMOUSE,
            0,
            Some(params.as_mut_ptr() as *mut _),
            SPIF_UPDATEINIFILE | SPIF_SENDCHANGE,
        )
        .map_err(|e| format!("SPI_SETMOUSE falló: {e}"))
    }
}

struct RegTweakDef {
    id: &'static str,
    cat: TweakCategory,
    title: &'static str,
    desc: &'static str,
    hklm: bool,
    sub: &'static str,
    name: &'static str,
    applied_val: u32,
    default_val: u32,
    requires_reboot: bool,
}

const REG_TWEAKS: &[RegTweakDef] = &[
    // PRIVACY & TELEMETRY
    RegTweakDef {
        id: "telemetry_min",
        cat: TweakCategory::Privacy,
        title: "Reducir telemetría diagnóstica de Windows al mínimo",
        desc: "Establece AllowTelemetry = 0 en políticas del sistema.",
        hklm: true,
        sub: r"SOFTWARE\Policies\Microsoft\Windows\DataCollection",
        name: "AllowTelemetry",
        applied_val: 0,
        default_val: 1,
        requires_reboot: false,
    },
    RegTweakDef {
        id: "advertising_id",
        cat: TweakCategory::Privacy,
        title: "Desactivar ID de publicidad personalizado",
        desc: "Evita que las aplicaciones usen tu ID de publicidad entre sesiones.",
        hklm: false,
        sub: r"Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo",
        name: "Enabled",
        applied_val: 0,
        default_val: 1,
        requires_reboot: false,
    },
    RegTweakDef {
        id: "start_suggestions",
        cat: TweakCategory::Privacy,
        title: "Desactivar anuncios y sugerencias en Menú Inicio",
        desc: "Oculta recomendaciones patrocinadas y apps sugeridas.",
        hklm: false,
        sub: r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
        name: "SubscribedContent-338388Enabled",
        applied_val: 0,
        default_val: 1,
        requires_reboot: false,
    },
    RegTweakDef {
        id: "bing_search",
        cat: TweakCategory::Privacy,
        title: "Desactivar búsqueda web de Bing en Menú Inicio",
        desc: "La búsqueda local de Windows se vuelve instantánea y no envía tecleos a Bing.",
        hklm: false,
        sub: r"Software\Policies\Microsoft\Windows\Explorer",
        name: "DisableSearchBoxSuggestions",
        applied_val: 1,
        default_val: 0,
        requires_reboot: false,
    },
    RegTweakDef {
        id: "widgets_news",
        cat: TweakCategory::Privacy,
        title: "Desactivar Widgets / Noticias e Intereses",
        desc: "Libera procesos WebView2 en segundo plano de la barra de tareas.",
        hklm: true,
        sub: r"SOFTWARE\Policies\Microsoft\Dsh",
        name: "AllowNewsAndInterests",
        applied_val: 0,
        default_val: 1,
        requires_reboot: true,
    },
    RegTweakDef {
        id: "copilot_disable",
        cat: TweakCategory::Privacy,
        title: "Desactivar Windows Copilot (política local)",
        desc: "Deshabilita la barra lateral de Copilot en Windows 11.",
        hklm: false,
        sub: r"Software\Policies\Microsoft\Windows\WindowsCopilot",
        name: "TurnOffWindowsCopilot",
        applied_val: 1,
        default_val: 0,
        requires_reboot: true,
    },
    RegTweakDef {
        id: "app_launch_track",
        cat: TweakCategory::Privacy,
        title: "Desactivar seguimiento de aplicaciones lanzadas",
        desc: "Impide que Windows registre historial de programas abiertos.",
        hklm: false,
        sub: r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
        name: "Start_TrackProgs",
        applied_val: 0,
        default_val: 1,
        requires_reboot: false,
    },
    RegTweakDef {
        id: "wer_disable",
        cat: TweakCategory::Privacy,
        title: "Silenciar envío automático de informes de error (WER)",
        desc: "Evita que Windows Error Reporting suba volcados y consuma disco.",
        hklm: true,
        sub: r"SOFTWARE\Microsoft\Windows\Windows Error Reporting",
        name: "Disabled",
        applied_val: 1,
        default_val: 0,
        requires_reboot: false,
    },
    // GAMING & LOCAL AI
    RegTweakDef {
        id: "gamedvr_off",
        cat: TweakCategory::GamingAi,
        title: "Desactivar grabación en 2º plano (GameDVR / Captures)",
        desc: "Elimina overhead de codificación GPU/VRAM y micro-stutters en juegos.",
        hklm: false,
        sub: r"System\GameConfigStore",
        name: "GameDVR_Enabled",
        applied_val: 0,
        default_val: 1,
        requires_reboot: false,
    },
    RegTweakDef {
        id: "game_mode_on",
        cat: TweakCategory::GamingAi,
        title: "Activar Modo Juego nativo de Windows",
        desc: "Prioriza procesos en primer plano y suspende Windows Update durante juegos.",
        hklm: false,
        sub: r"Software\Microsoft\GameBar",
        name: "AutoGameModeEnabled",
        applied_val: 1,
        default_val: 0,
        requires_reboot: false,
    },
    RegTweakDef {
        id: "hags_on",
        cat: TweakCategory::GamingAi,
        title: "Activar HAGS (Programación GPU acelerada por hardware)",
        desc: "Reduce latencia de cola GPU y habilita Frame Generation en GPUs modernas.",
        hklm: true,
        sub: r"SYSTEM\CurrentControlSet\Control\GraphicsDrivers",
        name: "HwSchMode",
        applied_val: 2,
        default_val: 1,
        requires_reboot: true,
    },
    RegTweakDef {
        id: "mmcss_responsiveness",
        cat: TweakCategory::GamingAi,
        title: "Optimizar prioridad MMCSS para Gaming / Audio (0% reserva)",
        desc: "Reduce SystemResponsiveness de 20% a 0% para máxima CPU en juegos/IA.",
        hklm: true,
        sub: r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile",
        name: "SystemResponsiveness",
        applied_val: 0,
        default_val: 20,
        requires_reboot: true,
    },
    RegTweakDef {
        id: "net_throttling_off",
        cat: TweakCategory::GamingAi,
        title: "Desactivar throttling de red multimedia",
        desc: "Pone NetworkThrottlingIndex = 0xFFFFFFFF para evitar picos de latencia de red.",
        hklm: true,
        sub: r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile",
        name: "NetworkThrottlingIndex",
        applied_val: 0xFFFF_FFFF,
        default_val: 10,
        requires_reboot: true,
    },
    // STORAGE & UI
    RegTweakDef {
        id: "transparency_off",
        cat: TweakCategory::StorageUi,
        title: "Desactivar efectos de transparencia de Windows (libera VRAM DWM)",
        desc: "Reduce consumo de VRAM y ciclos de GPU del compositor DWM.",
        hklm: false,
        sub: r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
        name: "EnableTransparency",
        applied_val: 0,
        default_val: 1,
        requires_reboot: false,
    },
    RegTweakDef {
        id: "storage_sense_on",
        cat: TweakCategory::StorageUi,
        title: "Activar Sensor de Almacenamiento nativo (Storage Sense)",
        desc: "Permite que Windows limpie temporales automáticamente sin apps en 2º plano.",
        hklm: false,
        sub: r"Software\Microsoft\Windows\CurrentVersion\StorageSense\Parameters\StoragePolicy",
        name: "01",
        applied_val: 1,
        default_val: 0,
        requires_reboot: false,
    },
    RegTweakDef {
        id: "fast_menu_delay",
        cat: TweakCategory::StorageUi,
        title: "Desactivar bloqueo de archivos descargados (sin Zone.Identifier)",
        desc: "Evita avisos innecesarios y streams ADS en archivos descargados (SaveZoneInformation).",
        hklm: false,
        sub: r"Software\Microsoft\Windows\CurrentVersion\Policies\Attachments",
        name: "SaveZoneInformation",
        applied_val: 1,
        default_val: 2,
        requires_reboot: false,
    },
];

/// Inspects the real current state of all 18 system tweaks on this Windows machine.
#[cfg(windows)]
pub fn inspect_all_tweaks() -> Vec<TweakState> {
    let mut out = Vec::with_capacity(REG_TWEAKS.len() + 2);

    // 1. Special high-impact tweak: Hibernation (hiberfil.sys can save 16–32 GB!)
    let hib_bytes = query_hiberfil_bytes();
    let hib_off = hib_bytes == 0;
    out.push(TweakState {
        id: "hibernation_off".into(),
        category: TweakCategory::StorageUi,
        title: "Desactivar Hibernación de Windows (elimina C:\\hiberfil.sys)".into(),
        description: if hib_bytes > 0 {
            format!(
                "hiberfil.sys ocupa ahora {} en C:. Desactivar hibernación libera ese espacio al instante (mantiene Suspender intacto).",
                tai_core::format_bytes(hib_bytes)
            )
        } else {
            "Hibernación ya desactivada (0 bytes ocupados por hiberfil.sys).".into()
        },
        badge: if hib_bytes > 0 {
            format!("Libera {}", tai_core::format_bytes(hib_bytes))
        } else {
            "Ahorrado".into()
        },
        enabled: hib_off,
        requires_reboot: false,
    });

    // 2. Special instant Gaming tweak: Mouse Acceleration 1:1
    out.push(TweakState {
        id: "mouse_accel_off".into(),
        category: TweakCategory::GamingAi,
        title: "Desactivar Aceleración del Ratón (precisión 1:1 Gaming)".into(),
        description: "Desactiva «Mejorar la precisión del puntero» al instante vía SPI_SETMOUSE.".into(),
        badge: "Instantáneo".into(),
        enabled: is_mouse_accel_disabled(),
        requires_reboot: false,
    });

    // 3. Registry tweaks
    for def in REG_TWEAKS {
        let cur = read_dword(def.hklm, def.sub, def.name);
        let applied = cur == Some(def.applied_val);
        out.push(TweakState {
            id: def.id.to_string(),
            category: def.cat,
            title: def.title.to_string(),
            description: def.desc.to_string(),
            badge: if def.requires_reboot {
                "Reinicio".into()
            } else {
                "Instantáneo".into()
            },
            enabled: applied,
            requires_reboot: def.requires_reboot,
        });
    }

    out
}

/// Applies or reverts a single tweak by ID, saving its original value in `tweaks_original_snapshot.json`.
#[cfg(windows)]
pub fn apply_tweak(id: &str, enable: bool) -> Result<String, String> {
    let mut snap = load_snapshot();

    if id == "hibernation_off" {
        if !snap.contains_key(id) {
            snap.insert(id.to_string(), OrigRegVal::Bool(query_hiberfil_bytes() == 0));
            save_snapshot(&snap);
        }
        let arg = if enable { "off" } else { "on" };
        let out = Command::new("powercfg.exe")
            .args(["/hibernate", arg])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("No se pudo ejecutar powercfg: {e}"))?;
        if out.status.success() {
            return Ok(if enable {
                "Hibernación desactivada: C:\\hiberfil.sys eliminado al instante.".into()
            } else {
                "Hibernación reactivada correctamente.".into()
            });
        } else {
            return Err("powercfg /hibernate falló (requiere privilegios de Administrador).".into());
        }
    }

    if id == "mouse_accel_off" {
        if !snap.contains_key(id) {
            snap.insert(id.to_string(), OrigRegVal::Bool(is_mouse_accel_disabled()));
            save_snapshot(&snap);
        }
        set_mouse_accel_disabled(enable)?;
        return Ok(if enable {
            "Aceleración del ratón desactivada (1:1 Gaming activo).".into()
        } else {
            "Aceleración del ratón restaurada.".into()
        });
    }

    let Some(def) = REG_TWEAKS.iter().find(|t| t.id == id) else {
        return Err(format!("Tweak desconocido: {}", id));
    };

    if enable {
        if !snap.contains_key(id) {
            let orig = match read_dword(def.hklm, def.sub, def.name) {
                Some(v) => OrigRegVal::Dword(v),
                None => OrigRegVal::NotPresent,
            };
            snap.insert(id.to_string(), orig);
            save_snapshot(&snap);
        }
        write_dword(def.hklm, def.sub, def.name, def.applied_val)?;
    } else {
        // True reversibility: restore exact original snapshot (deleting \Policies\ value if it was NotPresent!)
        match snap.remove(id) {
            Some(OrigRegVal::NotPresent) => {
                delete_reg_value(def.hklm, def.sub, def.name);
                save_snapshot(&snap);
            }
            Some(OrigRegVal::Dword(orig_v)) => {
                write_dword(def.hklm, def.sub, def.name, orig_v)?;
                save_snapshot(&snap);
            }
            _ => {
                if def.sub.to_ascii_lowercase().contains("\\policies\\") {
                    delete_reg_value(def.hklm, def.sub, def.name);
                } else {
                    write_dword(def.hklm, def.sub, def.name, def.default_val)?;
                }
            }
        }
    }

    Ok(format!(
        "{}: {}{}",
        def.title,
        if enable { "Activado" } else { "Desactivado" },
        if def.requires_reboot {
            " (se aplicará completamente al reiniciar)"
        } else {
            ""
        }
    ))
}

/// Restores every tweak modified by TAI Booster back to the exact original value recorded in the JSON snapshot.
#[cfg(windows)]
pub fn restore_all_tweaks_snapshot() -> Result<usize, String> {
    let snap = load_snapshot();
    if snap.is_empty() {
        return Ok(0);
    }
    let mut restored = 0usize;
    for (id, orig) in &snap {
        if id == "hibernation_off" {
            if let OrigRegVal::Bool(was_off) = orig {
                let _ = Command::new("powercfg.exe")
                    .args(["/hibernate", if *was_off { "off" } else { "on" }])
                    .creation_flags(CREATE_NO_WINDOW)
                    .output();
                restored += 1;
            }
            continue;
        }
        if id == "mouse_accel_off" {
            if let OrigRegVal::Bool(was_off) = orig {
                let _ = set_mouse_accel_disabled(*was_off);
                restored += 1;
            }
            continue;
        }
        if let Some(def) = REG_TWEAKS.iter().find(|t| t.id == id.as_str()) {
            match orig {
                OrigRegVal::Dword(v) => {
                    let _ = write_dword(def.hklm, def.sub, def.name, *v);
                    restored += 1;
                }
                OrigRegVal::NotPresent => {
                    delete_reg_value(def.hklm, def.sub, def.name);
                    restored += 1;
                }
                _ => {}
            }
        }
    }
    let _ = std::fs::remove_file(snapshot_path());
    Ok(restored)
}

#[cfg(not(windows))]
pub fn inspect_all_tweaks() -> Vec<TweakState> {
    Vec::new()
}

#[cfg(not(windows))]
pub fn apply_tweak(_id: &str, _enable: bool) -> Result<String, String> {
    Err("Solo disponible en Windows".into())
}

#[cfg(not(windows))]
pub fn restore_all_tweaks_snapshot() -> Result<usize, String> {
    Ok(0)
}
