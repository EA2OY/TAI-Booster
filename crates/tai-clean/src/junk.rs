use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};

use crate::custom_rules::{is_exclusion_matched, is_safe_custom_include, matches_include_pattern};
use crate::report::{CleanCategoryReport, DetailedCleanReport};

#[derive(Debug, Clone)]
pub struct CleanProgressEvent {
    pub progress: f32, // 0.0..1.0
    pub category: String,
    pub current_path: String,
    pub files_so_far: u32,
    pub bytes_so_far: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum JunkGroup {
    WindowsSystem,
    BrowsersSafeCache,
    BrowsersHistoryCookies,
    AppCaches,
    GpuShaders,
    RecycleBin,
}

impl JunkGroup {
    pub fn label(self) -> &'static str {
        match self {
            JunkGroup::WindowsSystem => "Temporales de Windows",
            JunkGroup::BrowsersSafeCache => "Caché segura de Navegadores",
            JunkGroup::BrowsersHistoryCookies => "Cookies / Historial (Cierra sesiones)",
            JunkGroup::AppCaches => "Caché de Aplicaciones",
            JunkGroup::GpuShaders => "Caché de Shaders GPU (DirectX / NVIDIA / AMD)",
            JunkGroup::RecycleBin => "Papelera de Reciclaje",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JunkTargetResult {
    pub id: String,
    pub group: JunkGroup,
    pub label: String,
    pub subtitle: String,
    pub warning_badge: Option<String>,
    pub default_checked: bool,
    pub bytes_reclaimable: u64,
    pub file_count: u32,
    pub paths: Vec<PathBuf>,
    pub is_recycle_bin: bool,
    #[serde(default)]
    pub is_clipboard: bool,
    /// When true, files modified within the last `min_age_mins` minutes are skipped safely.
    pub skip_recent_files: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct JunkCleanReport {
    pub bytes_freed: u64,
    pub files_deleted: u32,
    pub files_skipped_in_use: u32,
    pub recycle_bin_emptied: bool,
    pub errors: Vec<String>,
}

/// Hardcoded untouchable denylist for browsers (passwords, bookmarks, wallets, IndexedDB, Firefox places.sqlite).
/// NEVER deleted by TAI Booster under any circumstance!
pub const BROWSER_PROTECTED_NAMES: &[&str] = &[
    "login data",
    "login data for account",
    "web data",
    "bookmarks",
    "bookmarks.bak",
    "preferences",
    "secure preferences",
    "local state",
    "extension state",
    "local extension settings",
    "indexeddb",
    "places.sqlite",
    "key4.db",
    "logins.json",
    "cert9.db",
    "favicons.sqlite",
];

pub fn is_browser_protected_path(path: &Path) -> bool {
    for comp in path.components() {
        let lower = comp.as_os_str().to_string_lossy().to_ascii_lowercase();
        if BROWSER_PROTECTED_NAMES.contains(&lower.as_str()) {
            return true;
        }
    }
    false
}

/// Scans all junk categories (28+ subcategories across Windows, multi-profile browsers, Apps,
/// Local AI caches, GPU shaders, Recycle Bin, Clipboard, and custom user includes) with live
/// progress callbacks and cooperative cancellation.
pub fn scan_junk_targets_with_progress<F>(
    min_temp_age_mins: u64,
    exclusions: &[String],
    custom_includes: &[tai_core::CustomCleanInclude],
    cancel: &AtomicBool,
    mut on_progress: F,
) -> Vec<JunkTargetResult>
where
    F: FnMut(CleanProgressEvent),
{
    let mut results = Vec::new();
    let cutoff = SystemTime::now()
        .checked_sub(Duration::from_secs(min_temp_age_mins * 60))
        .unwrap_or(SystemTime::UNIX_EPOCH);
    let cutoff_24h = SystemTime::now()
        .checked_sub(Duration::from_secs(24 * 3600))
        .unwrap_or(SystemTime::UNIX_EPOCH);
    let cutoff_30d = SystemTime::now()
        .checked_sub(Duration::from_secs(30 * 24 * 3600))
        .unwrap_or(SystemTime::UNIX_EPOCH);

    let local_app = std::env::var("LOCALAPPDATA").ok().map(PathBuf::from);
    let roaming_app = std::env::var("APPDATA").ok().map(PathBuf::from);
    let user_prof = std::env::var("USERPROFILE").ok().map(PathBuf::from);
    let win_dir = PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into()));
    let prog_data = PathBuf::from(std::env::var("ProgramData").unwrap_or_else(|_| "C:\\ProgramData".into()));

    let mut step = 0.0f32;
    let total_steps = 18.0f32;
    let mut emit = |cat: &str, path: &str, cur_res: &[JunkTargetResult]| {
        step += 1.0;
        let files: u32 = cur_res.iter().map(|r| r.file_count).sum();
        let bytes: u64 = cur_res.iter().map(|r| r.bytes_reclaimable).sum();
        on_progress(CleanProgressEvent {
            progress: (step / total_steps).clamp(0.0, 1.0),
            category: cat.to_string(),
            current_path: path.to_string(),
            files_so_far: files,
            bytes_so_far: bytes,
        });
    };

    // === 1. WINDOWS SYSTEM (13 granular subcategories) ===
    if cancel.load(Ordering::Relaxed) {
        return results;
    }
    let mut win_temp_dirs = vec![win_dir.join("Temp")];
    if let Some(ref la) = local_app {
        win_temp_dirs.push(la.join("Temp"));
    }
    emit("Temporales de Windows y Usuario", &win_temp_dirs[0].to_string_lossy(), &results);
    add_dir_target(
        &mut results,
        "win_temp",
        JunkGroup::WindowsSystem,
        "Archivos temporales de Windows y Usuario",
        "Omite automáticamente archivos modificados en la última hora",
        None,
        true,
        true,
        &win_temp_dirs,
        Some(cutoff),
    );

    if cancel.load(Ordering::Relaxed) {
        return results;
    }
    emit("Windows Update & Delivery Optimization", r"C:\Windows\SoftwareDistribution\Download", &results);
    add_dir_target(
        &mut results,
        "win_wu_download",
        JunkGroup::WindowsSystem,
        "Caché de descargas de Windows Update",
        "Solo SoftwareDistribution\\Download (conserva DataStore.edb)",
        None,
        true,
        false,
        &[win_dir.join("SoftwareDistribution").join("Download")],
        None,
    );
    add_dir_target(
        &mut results,
        "win_delivery_opt",
        JunkGroup::WindowsSystem,
        "Caché de Optimización de Entrega (Delivery Optimization)",
        "Paquetes P2P ya instalados de actualizaciones de Windows y Store",
        None,
        true,
        false,
        &[win_dir
            .join("ServiceProfiles")
            .join("NetworkService")
            .join("AppData")
            .join("Local")
            .join("Microsoft")
            .join("Windows")
            .join("DeliveryOptimization")
            .join("Cache")],
        None,
    );

    if cancel.load(Ordering::Relaxed) {
        return results;
    }
    emit("Volcados de errores, Minidumps y WER", r"C:\Windows\Minidump", &results);
    let mut crash_dirs = vec![
        win_dir.join("Minidump"),
        prog_data.join("Microsoft").join("Windows").join("WER").join("ReportQueue"),
        prog_data.join("Microsoft").join("Windows").join("WER").join("ReportArchive"),
    ];
    if let Some(ref la) = local_app {
        crash_dirs.push(la.join("CrashDumps"));
    }
    add_dir_target(
        &mut results,
        "win_crash_dumps",
        JunkGroup::WindowsSystem,
        "Volcados de errores (Minidumps, CrashDumps y WER)",
        "Informes de bloqueos y diagnósticos antiguos",
        None,
        true,
        false,
        &crash_dirs,
        None,
    );
    let mem_dmp = win_dir.join("MEMORY.DMP");
    if mem_dmp.is_file() {
        add_file_list_target(
            &mut results,
            "win_memory_dmp",
            JunkGroup::WindowsSystem,
            "Volcado completo de kernel (MEMORY.DMP)",
            "Archivo de pantallazo azul anterior (puede ocupar varios GB)",
            None,
            true,
            vec![mem_dmp],
        );
    }

    if cancel.load(Ordering::Relaxed) {
        return results;
    }
    emit("Logs de Windows (>24h), Cachés de Iconos/Fuentes y Miniaturas", r"C:\Windows\Logs", &results);
    add_dir_target(
        &mut results,
        "win_logs",
        JunkGroup::WindowsSystem,
        "Registros antiguos de Windows (CBS / DISM / Panther >24h)",
        "Logs de mantenimiento y diagnóstico no bloqueados",
        None,
        true,
        false,
        &[
            win_dir.join("Logs").join("CBS"),
            win_dir.join("Logs").join("DISM"),
            win_dir.join("Panther"),
        ],
        Some(cutoff_24h),
    );
    if let Some(ref la) = local_app {
        let exp_dir = la.join("Microsoft").join("Windows").join("Explorer");
        let thumb_files = collect_matching_files(&exp_dir, "thumbcache_", ".db");
        add_file_list_target(
            &mut results,
            "win_thumbcache",
            JunkGroup::WindowsSystem,
            "Caché de miniaturas de Windows",
            "Se reconstruye automáticamente al abrir carpetas con imágenes",
            None,
            false,
            thumb_files,
        );
        let icon_files = collect_matching_files(&exp_dir, "iconcache_", ".db");
        add_file_list_target(
            &mut results,
            "win_iconcache",
            JunkGroup::WindowsSystem,
            "Caché de iconos del Explorador",
            "Útil si algún icono aparece en blanco o corrupto",
            None,
            false,
            icon_files,
        );
    }
    add_dir_target(
        &mut results,
        "win_fontcache",
        JunkGroup::WindowsSystem,
        "Caché temporal de fuentes de Windows",
        "Archivos regenerables de servicio FontCache",
        None,
        false,
        false,
        &[win_dir
            .join("ServiceProfiles")
            .join("LocalService")
            .join("AppData")
            .join("Local")
            .join("FontCache")],
        Some(cutoff_24h),
    );

    if cancel.load(Ordering::Relaxed) {
        return results;
    }
    emit("Prefetch antiguo (>30d) y restos instaladores GPU", r"C:\Windows\Prefetch", &results);
    add_dir_target(
        &mut results,
        "win_prefetch_old",
        JunkGroup::WindowsSystem,
        "Datos antiguos de Prefetch (>30 días)",
        "Opcional: elimina entradas obsoletas sin tocar las recientes",
        Some("Opcional".into()),
        false,
        false,
        &[win_dir.join("Prefetch")],
        Some(cutoff_30d),
    );
    let mut gpu_inst_dirs = Vec::new();
    for p in [r"C:\NVIDIA", r"C:\AMD", r"C:\Intel\Logs"] {
        let pb = PathBuf::from(p);
        if pb.is_dir() {
            gpu_inst_dirs.push(pb);
        }
    }
    if !gpu_inst_dirs.is_empty() {
        add_dir_target(
            &mut results,
            "win_gpu_installers",
            JunkGroup::WindowsSystem,
            "Instaladores desempaquetados de GPU (C:\\NVIDIA / C:\\AMD)",
            "Carpetas de extracción antiguas tras instalar drivers gráficos (2–10 GB)",
            Some("Opcional".into()),
            false,
            false,
            &gpu_inst_dirs,
            None,
        );
    }

    // Clipboard clean target
    let clip_bytes = query_clipboard_size();
    if clip_bytes > 0 {
        results.push(JunkTargetResult {
            id: "win_clipboard".into(),
            group: JunkGroup::WindowsSystem,
            label: "Portapapeles de Windows".into(),
            subtitle: "Vacía el contenido actual en memoria del portapapeles".into(),
            warning_badge: None,
            default_checked: false,
            bytes_reclaimable: clip_bytes,
            file_count: 1,
            paths: Vec::new(),
            is_recycle_bin: false,
            is_clipboard: true,
            skip_recent_files: false,
        });
    }

    // === 2. MULTI-PROFILE BROWSERS ===
    if cancel.load(Ordering::Relaxed) {
        return results;
    }
    emit("Navegadores Chromium (todos los perfiles)", "Chrome / Edge / Brave / Vivaldi / Opera", &results);
    if let Some(ref la) = local_app {
        let chromium_roots: &[(&str, &str, PathBuf)] = &[
            ("chrome", "Google Chrome", la.join("Google\\Chrome\\User Data")),
            ("edge", "Microsoft Edge", la.join("Microsoft\\Edge\\User Data")),
            ("brave", "Brave Browser", la.join("BraveSoftware\\Brave-Browser\\User Data")),
            ("vivaldi", "Vivaldi", la.join("Vivaldi\\User Data")),
        ];
        for (id, name, user_data) in chromium_roots {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            scan_chromium_browser(&mut results, id, name, user_data);
        }
    }
    if let Some(ref ra) = roaming_app {
        scan_chromium_browser(
            &mut results,
            "opera",
            "Opera",
            &ra.join("Opera Software\\Opera Stable"),
        );
        scan_chromium_browser(
            &mut results,
            "operagx",
            "Opera GX",
            &ra.join("Opera Software\\Opera GX Stable"),
        );
    }
    if let Some(ref la) = local_app {
        // Opera & Opera GX store heavy Cache/Media Cache under %LOCALAPPDATA% separately from %APPDATA%!
        add_dir_target(
            &mut results,
            "browser_cache_opera_local",
            JunkGroup::BrowsersSafeCache,
            "Opera / Opera GX — Caché local (LocalAppData)",
            "Caché web regenerable de Opera en LocalAppData (conserva sesiones y marcadores)",
            None,
            true,
            false,
            &[
                la.join("Opera Software\\Opera Stable\\Cache"),
                la.join("Opera Software\\Opera Stable\\System Cache"),
                la.join("Opera Software\\Opera GX Stable\\Cache"),
                la.join("Opera Software\\Opera GX Stable\\System Cache"),
            ],
            None,
        );
    }
    emit("Navegadores Gecko (Firefox / LibreWolf)", "Mozilla Firefox / LibreWolf", &results);
    if let Some(ref la) = local_app {
        scan_firefox_browser(
            &mut results,
            "firefox",
            "Mozilla Firefox",
            &la.join("Mozilla\\Firefox\\Profiles"),
        );
        scan_firefox_browser(
            &mut results,
            "librewolf",
            "LibreWolf",
            &la.join("LibreWolf\\Profiles"),
        );
    }

    // === 3. GPU SHADERS, APPS & LOCAL AI CACHES ===
    if cancel.load(Ordering::Relaxed) {
        return results;
    }
    emit("Caché de Shaders GPU (DirectX / NVIDIA / AMD / Intel)", "D3DSCache / DXCache / GLCache", &results);
    if let Some(ref la) = local_app {
        let mut gpu_dirs = vec![
            la.join("D3DSCache"),
            la.join("NVIDIA\\DXCache"),
            la.join("NVIDIA\\GLCache"),
            la.join("AMD\\DxCache"),
            la.join("AMD\\GLCache"),
            la.join("Intel\\ShaderCache"),
        ];
        if let Some(ref ra) = roaming_app {
            gpu_dirs.push(ra.join("NVIDIA\\ComputeCache"));
        }
        add_dir_target(
            &mut results,
            "gpu_shaders",
            JunkGroup::GpuShaders,
            "Caché de Shaders DirectX / NVIDIA / AMD / Intel",
            "Útil si notas stutters tras actualizar drivers (se recompilan al jugar)",
            None,
            false,
            false,
            &gpu_dirs,
            None,
        );
    }

    emit("Caché de Aplicaciones (Discord / Steam / Spotify / VS Code / Cursor)", "AppData Caches", &results);
    if let Some(ref ra) = roaming_app {
        add_dir_target(
            &mut results,
            "app_discord",
            JunkGroup::AppCaches,
            "Discord — Caché multimedia y GPU",
            "No cierra sesión ni borra ajustes",
            None,
            true,
            false,
            &[
                ra.join("discord\\Cache\\Cache_Data"),
                ra.join("discord\\Code Cache"),
                ra.join("discord\\GPUCache"),
            ],
            None,
        );
        add_dir_target(
            &mut results,
            "app_vscode_cursor",
            JunkGroup::AppCaches,
            "VS Code / Cursor — Caché de editor y GPU",
            "Conserva extensiones, workspaces y ajustes",
            None,
            false,
            false,
            &[
                ra.join("Code\\Cache\\Cache_Data"),
                ra.join("Code\\CachedData"),
                ra.join("Code\\GPUCache"),
                ra.join("Cursor\\Cache\\Cache_Data"),
                ra.join("Cursor\\CachedData"),
                ra.join("Cursor\\GPUCache"),
            ],
            None,
        );
    }
    if let Some(ref la) = local_app {
        add_dir_target(
            &mut results,
            "app_steam_spotify",
            JunkGroup::AppCaches,
            "Steam HTML Cache y caché de Spotify",
            "Solo cachés temporales regenerables",
            None,
            false,
            false,
            &[
                la.join("Steam\\htmlcache\\Cache\\Cache_Data"),
                la.join("Spotify\\Data"),
            ],
            None,
        );
        add_dir_target(
            &mut results,
            "ai_pip_uv",
            JunkGroup::AppCaches,
            "IA / Dev: Caché de paquetes Python (pip / uv)",
            "Wheels descargados previamente (100% regenerables, ahorra GBs)",
            None,
            false,
            false,
            &[la.join("pip\\cache"), la.join("uv\\cache")],
            None,
        );
    }

    emit("Cachés regenerables de IA Local (HuggingFace parciales / PyTorch / Triton)", ".cache/huggingface & torch", &results);
    if let Some(ref up) = user_prof {
        // HuggingFace .locks and incomplete partial downloads ONLY (NEVER deletes .gguf / .safetensors!)
        let hf_hub = up.join(".cache\\huggingface\\hub");
        if hf_hub.is_dir() {
            let mut hf_junk = Vec::new();
            collect_hf_incomplete_and_locks(&hf_hub, cutoff, &mut hf_junk, 0);
            add_file_list_target(
                &mut results,
                "ai_hf_partials",
                JunkGroup::AppCaches,
                "IA Local: Descargas incompletas y .locks de HuggingFace",
                "Solo archivos .incomplete/.lock antiguos (>60 min); JAMÁS toca modelos completos",
                None,
                true,
                hf_junk,
            );
        }
        let mut torch_dirs = vec![
            up.join(".triton\\cache"),
            up.join(".nv\\ComputeCache"),
        ];
        if let Some(ref la) = local_app {
            torch_dirs.push(la.join("Temp\\torchinductor_cache"));
        }
        add_dir_target(
            &mut results,
            "ai_torch_triton",
            JunkGroup::AppCaches,
            "IA Local: Caché compilada de Triton / PyTorch / CUDA",
            "Kernels compilados temporales regenerables",
            None,
            false,
            false,
            &torch_dirs,
            None,
        );
    }

    // === 4. CUSTOM USER INCLUDE FOLDERS ===
    if !custom_includes.is_empty() && !cancel.load(Ordering::Relaxed) {
        emit("Carpetas personalizadas del usuario", "Inclusiones personalizadas", &results);
        for (i, inc) in custom_includes.iter().enumerate() {
            let p = PathBuf::from(&inc.path);
            if is_safe_custom_include(&p).is_err() {
                continue;
            }
            let mut files = Vec::new();
            let mut bytes = 0u64;
            collect_custom_include_files(&p, &inc.pattern, inc.recursive, exclusions, &mut files, &mut bytes, 0);
            if !files.is_empty() {
                results.push(JunkTargetResult {
                    id: format!("custom_inc_{}", i),
                    group: JunkGroup::AppCaches,
                    label: format!("Personalizada: {}", inc.path),
                    subtitle: format!(
                        "Patrón: {} · {}",
                        if inc.pattern.trim().is_empty() { "*" } else { inc.pattern.trim() },
                        if inc.recursive { "Recursivo" } else { "Solo raíz" }
                    ),
                    warning_badge: Some("Personalizada".into()),
                    default_checked: true,
                    bytes_reclaimable: bytes,
                    file_count: files.len() as u32,
                    paths: files,
                    is_recycle_bin: false,
                    is_clipboard: false,
                    skip_recent_files: false,
                });
            }
        }
    }

    // === 5. RECYCLE BIN ===
    emit("Papelera de Reciclaje", "Recycle Bin", &results);
    let (rb_bytes, rb_count) = query_recycle_bin();
    results.push(JunkTargetResult {
        id: "recycle_bin".into(),
        group: JunkGroup::RecycleBin,
        label: "Papelera de Reciclaje".into(),
        subtitle: "Vacía definitivamente los archivos en la Papelera".into(),
        warning_badge: Some("Irreversible".into()),
        default_checked: false,
        bytes_reclaimable: rb_bytes,
        file_count: rb_count,
        paths: Vec::new(),
        is_recycle_bin: true,
        is_clipboard: false,
        skip_recent_files: false,
    });

    // Apply user exclusions cleanly across all discovered targets
    if !exclusions.is_empty() {
        for t in &mut results {
            if t.paths.is_empty() {
                continue;
            }
            t.paths.retain(|p| !is_exclusion_matched(p, exclusions));
            t.file_count = t.paths.len() as u32;
            t.bytes_reclaimable = t
                .paths
                .iter()
                .map(|p| std::fs::metadata(p).map(|m| m.len()).unwrap_or(0))
                .sum();
        }
        results.retain(|t| t.is_recycle_bin || t.is_clipboard || t.file_count > 0);
    }

    emit("Análisis finalizado", "", &results);
    results
}

/// Backward-compatible simple scan wrapper.
pub fn scan_junk_targets(min_temp_age_mins: u64) -> Vec<JunkTargetResult> {
    let never = AtomicBool::new(false);
    scan_junk_targets_with_progress(min_temp_age_mins, &[], &[], &never, |_| {})
}

fn collect_hf_incomplete_and_locks(
    dir: &Path,
    cutoff: SystemTime,
    out: &mut Vec<PathBuf>,
    depth: usize,
) {
    if depth > 6 {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let p = e.path();
        if let Ok(m) = std::fs::symlink_metadata(&p) {
            if m.file_type().is_symlink() {
                continue;
            }
            if m.is_dir() {
                collect_hf_incomplete_and_locks(&p, cutoff, out, depth + 1);
            } else if m.is_file() {
                let name = e.file_name().to_string_lossy().to_ascii_lowercase();
                if name.ends_with(".incomplete") || name.ends_with(".lock") {
                    if let Ok(mod_t) = m.modified() {
                        if mod_t <= cutoff {
                            out.push(p);
                        }
                    }
                }
            }
        }
    }
}

fn collect_custom_include_files(
    dir: &Path,
    pattern: &str,
    recursive: bool,
    exclusions: &[String],
    out_files: &mut Vec<PathBuf>,
    out_bytes: &mut u64,
    depth: usize,
) {
    if depth > 12 || is_browser_protected_path(dir) || is_exclusion_matched(dir, exclusions) {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let p = e.path();
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            if recursive {
                collect_custom_include_files(&p, pattern, recursive, exclusions, out_files, out_bytes, depth + 1);
            }
        } else if meta.is_file() {
            if is_browser_protected_path(&p) || is_exclusion_matched(&p, exclusions) {
                continue;
            }
            let fname = e.file_name().to_string_lossy().to_string();
            if matches_include_pattern(&fname, pattern) {
                *out_bytes += meta.len();
                out_files.push(p);
            }
        }
    }
}

#[cfg(windows)]
fn query_clipboard_size() -> u64 {
    use windows::Win32::System::DataExchange::{
        CloseClipboard, EnumClipboardFormats, GetClipboardData, OpenClipboard,
    };
    use windows::Win32::System::Memory::GlobalSize;

    unsafe {
        if OpenClipboard(None).is_err() {
            return 0;
        }
        let mut total = 0u64;
        let mut fmt = EnumClipboardFormats(0);
        while fmt != 0 {
            if let Ok(h) = GetClipboardData(fmt) {
                let sz = GlobalSize(windows::Win32::Foundation::HGLOBAL(h.0));
                if sz > 0 && sz < 512 * 1024 * 1024 {
                    total = total.saturating_add(sz as u64);
                }
            }
            fmt = EnumClipboardFormats(fmt);
        }
        let _ = CloseClipboard();
        total
    }
}

#[cfg(not(windows))]
fn query_clipboard_size() -> u64 {
    0
}

#[cfg(windows)]
fn clear_clipboard() -> bool {
    use windows::Win32::System::DataExchange::{CloseClipboard, EmptyClipboard, OpenClipboard};
    unsafe {
        if OpenClipboard(None).is_ok() {
            let ok = EmptyClipboard().is_ok();
            let _ = CloseClipboard();
            return ok;
        }
    }
    false
}

#[cfg(not(windows))]
fn clear_clipboard() -> bool {
    false
}

fn scan_chromium_browser(
    out: &mut Vec<JunkTargetResult>,
    id_prefix: &str,
    browser_name: &str,
    user_data_dir: &Path,
) {
    if !user_data_dir.is_dir() {
        return;
    }

    // Discover profiles: Default, Profile *, or root itself (Opera)
    let mut profiles = Vec::new();
    if user_data_dir.join("Preferences").is_file() {
        profiles.push(user_data_dir.to_path_buf());
    }
    if let Ok(rd) = std::fs::read_dir(user_data_dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name == "Default"
                    || name.starts_with("Profile ")
                    || name.starts_with("Guest Profile")
                {
                    profiles.push(p);
                }
            }
        }
    }
    if profiles.is_empty() {
        return;
    }

    let mut safe_cache_dirs = Vec::new();
    let mut cookie_files = Vec::new();
    for prof in &profiles {
        for sub in [
            "Cache",
            "Code Cache",
            "GPUCache",
            "DawnWebGPUCache",
            "DawnGraphiteCache",
            "Service Worker\\CacheStorage",
            "Service Worker\\ScriptCache",
            "ShaderCache",
        ] {
            let cand = prof.join(sub);
            if cand.is_dir() {
                safe_cache_dirs.push(cand);
            }
        }
        // Cookies & History (separate opt-in with explicit warning; NEVER passwords/bookmarks/IndexedDB!)
        for f in ["Network\\Cookies", "Cookies", "History"] {
            let cand = prof.join(f);
            if cand.is_file() && !is_browser_protected_path(&cand) {
                cookie_files.push(cand);
            }
        }
    }

    add_dir_target(
        out,
        &format!("browser_cache_{}", id_prefix),
        JunkGroup::BrowsersSafeCache,
        &format!("{} — Caché segura ({} perfil/es)", browser_name, profiles.len()),
        "No cierra sesiones ni borra contraseñas, marcadores ni extensiones",
        None,
        true,
        false,
        &safe_cache_dirs,
        None,
    );

    if !cookie_files.is_empty() {
        add_file_list_target(
            out,
            &format!("browser_cookies_{}", id_prefix),
            JunkGroup::BrowsersHistoryCookies,
            &format!("{} — Cookies e Historial", browser_name),
            "Cierra sesiones web (conserva contraseñas, marcadores y wallets/IndexedDB)",
            Some("Cierra sesiones".into()),
            false,
            cookie_files,
        );
    }
}

fn scan_firefox_browser(
    out: &mut Vec<JunkTargetResult>,
    id_prefix: &str,
    browser_name: &str,
    profiles_root: &Path,
) {
    if !profiles_root.is_dir() {
        return;
    }
    let mut cache_dirs = Vec::new();
    let mut prof_count = 0usize;
    if let Ok(rd) = std::fs::read_dir(profiles_root) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                prof_count += 1;
                for sub in ["cache2", "startupCache", "shader-cache", "thumbnails"] {
                    let cand = p.join(sub);
                    if cand.is_dir() {
                        cache_dirs.push(cand);
                    }
                }
            }
        }
    }
    if prof_count == 0 {
        return;
    }
    // NOTE: places.sqlite (bookmarks + history), key4.db, logins.json are STRICTLY UNTOUCHED!
    add_dir_target(
        out,
        &format!("browser_cache_{}", id_prefix),
        JunkGroup::BrowsersSafeCache,
        &format!("{} — Caché segura ({} perfil/es)", browser_name, prof_count),
        "Solo cache2/startupCache (intocables marcadores, historial y contraseñas)",
        None,
        true,
        false,
        &cache_dirs,
        None,
    );
}

fn collect_matching_files(dir: &Path, prefix: &str, suffix: &str) -> Vec<PathBuf> {
    let mut files = Vec::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_file() {
                let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                if name.starts_with(prefix) && name.ends_with(suffix) {
                    files.push(p);
                }
            }
        }
    }
    files
}

#[allow(clippy::too_many_arguments)]
fn add_dir_target(
    out: &mut Vec<JunkTargetResult>,
    id: &str,
    group: JunkGroup,
    label: &str,
    subtitle: &str,
    warning_badge: Option<String>,
    default_checked: bool,
    skip_recent_files: bool,
    dirs: &[PathBuf],
    cutoff: Option<SystemTime>,
) {
    let mut files = Vec::new();
    let mut total_bytes = 0u64;
    let mut seen_dirs = std::collections::HashSet::new();

    for d in dirs {
        if !d.is_dir() {
            continue;
        }
        let key = d.to_string_lossy().to_ascii_lowercase();
        if !seen_dirs.insert(key) {
            continue;
        }
        walk_collect_files(d, cutoff, &mut files, &mut total_bytes, 0);
    }

    // Deduplicate files across overlapping subdirectories so sizes/counts are NEVER double-counted!
    let mut seen_files = std::collections::HashSet::with_capacity(files.len());
    files.retain(|p| seen_files.insert(p.to_string_lossy().to_ascii_lowercase()));
    total_bytes = files
        .iter()
        .map(|p| std::fs::metadata(p).map(|m| m.len()).unwrap_or(0))
        .sum();

    if total_bytes == 0 && files.is_empty() {
        return;
    }

    out.push(JunkTargetResult {
        id: id.into(),
        group,
        label: label.into(),
        subtitle: subtitle.into(),
        warning_badge,
        default_checked,
        bytes_reclaimable: total_bytes,
        file_count: files.len() as u32,
        paths: files,
        is_recycle_bin: false,
        is_clipboard: false,
        skip_recent_files,
    });
}

fn add_file_list_target(
    out: &mut Vec<JunkTargetResult>,
    id: &str,
    group: JunkGroup,
    label: &str,
    subtitle: &str,
    warning_badge: Option<String>,
    default_checked: bool,
    files: Vec<PathBuf>,
) {
    let mut total_bytes = 0u64;
    let mut valid = Vec::new();
    for f in files {
        if is_browser_protected_path(&f) {
            continue;
        }
        if let Ok(meta) = std::fs::metadata(&f) {
            if meta.is_file() {
                total_bytes += meta.len();
                valid.push(f);
            }
        }
    }
    if valid.is_empty() {
        return;
    }
    out.push(JunkTargetResult {
        id: id.into(),
        group,
        label: label.into(),
        subtitle: subtitle.into(),
        warning_badge,
        default_checked,
        bytes_reclaimable: total_bytes,
        file_count: valid.len() as u32,
        paths: valid,
        is_recycle_bin: false,
        is_clipboard: false,
        skip_recent_files: false,
    });
}

fn walk_collect_files(
    dir: &Path,
    cutoff: Option<SystemTime>,
    out_files: &mut Vec<PathBuf>,
    out_bytes: &mut u64,
    depth: usize,
) {
    if depth > 16 || is_browser_protected_path(dir) {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            walk_collect_files(&p, cutoff, out_files, out_bytes, depth + 1);
        } else if meta.is_file() {
            if is_browser_protected_path(&p) {
                continue;
            }
            if let Some(cut) = cutoff {
                if let Ok(modified) = meta.modified() {
                    if modified > cut {
                        continue; // Active recent temp file (< 60 mins old)
                    }
                }
            }
            *out_bytes += meta.len();
            out_files.push(p);
        }
    }
}

/// Executes granular cleaning with real-time progress reporting, cancellation support,
/// 60-minute guard re-verification, and per-category `DetailedCleanReport` (including exact locked paths!).
pub fn clean_junk_targets_with_progress<F>(
    selected: &[&JunkTargetResult],
    exclusions: &[String],
    cancel: &AtomicBool,
    mut on_progress: F,
) -> DetailedCleanReport
where
    F: FnMut(CleanProgressEvent),
{
    let started = Instant::now();
    let mut report = DetailedCleanReport::default();
    let cutoff = SystemTime::now()
        .checked_sub(Duration::from_secs(60 * 60))
        .unwrap_or(SystemTime::UNIX_EPOCH);
    let mut parent_dirs_to_prune: std::collections::HashSet<PathBuf> =
        std::collections::HashSet::new();

    let total_files: usize = selected
        .iter()
        .map(|t| t.paths.len().max(1))
        .sum::<usize>()
        .max(1);
    let mut processed = 0usize;
    let mut last_emit = Instant::now() - Duration::from_secs(1);

    for target in selected {
        if cancel.load(Ordering::Relaxed) {
            report.cancelled = true;
            break;
        }
        let mut cat_rep = CleanCategoryReport {
            target_id: target.id.clone(),
            category_label: target.label.clone(),
            bytes_freed: 0,
            files_deleted: 0,
            files_skipped: 0,
            locked_paths: Vec::new(),
        };

        if target.is_clipboard {
            processed += 1;
            if clear_clipboard() {
                cat_rep.bytes_freed = target.bytes_reclaimable;
                cat_rep.files_deleted = 1;
                report.total_bytes_freed += target.bytes_reclaimable;
                report.total_files_deleted += 1;
            }
            report.categories.push(cat_rep);
            continue;
        }

        if target.is_recycle_bin {
            processed += 1;
            on_progress(CleanProgressEvent {
                progress: (processed as f32 / total_files as f32).clamp(0.0, 1.0),
                category: target.label.clone(),
                current_path: "Vaciando Papelera de Reciclaje...".into(),
                files_so_far: report.total_files_deleted,
                bytes_so_far: report.total_bytes_freed,
            });
            if empty_recycle_bin() {
                cat_rep.bytes_freed = target.bytes_reclaimable;
                cat_rep.files_deleted = target.file_count;
                report.total_bytes_freed += target.bytes_reclaimable;
                report.total_files_deleted += target.file_count;
            } else {
                report
                    .errors
                    .push("No se pudo vaciar la Papelera de Reciclaje.".into());
            }
            report.categories.push(cat_rep);
            continue;
        }

        for path in &target.paths {
            if cancel.load(Ordering::Relaxed) {
                report.cancelled = true;
                break;
            }
            processed += 1;
            if is_browser_protected_path(path) || is_exclusion_matched(path, exclusions) {
                continue;
            }
            if last_emit.elapsed() >= Duration::from_millis(40) {
                last_emit = Instant::now();
                on_progress(CleanProgressEvent {
                    progress: (processed as f32 / total_files as f32).clamp(0.0, 1.0),
                    category: target.label.clone(),
                    current_path: path.to_string_lossy().to_string(),
                    files_so_far: report.total_files_deleted,
                    bytes_so_far: report.total_bytes_freed,
                });
            }

            let meta = match std::fs::metadata(path) {
                Ok(m) => m,
                Err(_) => continue,
            };
            if target.skip_recent_files {
                if let Ok(modified) = meta.modified() {
                    if modified > cutoff {
                        cat_rep.files_skipped += 1;
                        report.total_files_skipped += 1;
                        continue;
                    }
                }
            }
            let size = meta.len();
            match std::fs::remove_file(path) {
                Ok(()) => {
                    cat_rep.bytes_freed += size;
                    cat_rep.files_deleted += 1;
                    report.total_bytes_freed += size;
                    report.total_files_deleted += 1;
                    if target.skip_recent_files {
                        if let Some(p) = path.parent() {
                            parent_dirs_to_prune.insert(p.to_path_buf());
                        }
                    }
                }
                Err(_) => {
                    cat_rep.files_skipped += 1;
                    report.total_files_skipped += 1;
                    if cat_rep.locked_paths.len() < 32 {
                        cat_rep.locked_paths.push(path.clone());
                    }
                    if report.all_locked_paths.len() < 120 {
                        report.all_locked_paths.push(path.clone());
                    }
                }
            }
        }
        report.categories.push(cat_rep);
    }

    // Best-effort non-recursive removal of empty temp subfolders
    let mut dirs: Vec<PathBuf> = parent_dirs_to_prune.into_iter().collect();
    dirs.sort_by_key(|b| std::cmp::Reverse(b.components().count()));
    for d in dirs {
        let lower = d.to_string_lossy().to_ascii_lowercase();
        if lower.ends_with("\\temp") || lower.ends_with("\\tmp") {
            continue;
        }
        let _ = std::fs::remove_dir(&d);
    }

    report.elapsed_ms = started.elapsed().as_millis() as u64;
    report
}

/// Backward-compatible wrapper returning `JunkCleanReport`.
pub fn clean_junk_targets(selected: &[&JunkTargetResult]) -> JunkCleanReport {
    let never = AtomicBool::new(false);
    let det = clean_junk_targets_with_progress(selected, &[], &never, |_| {});
    JunkCleanReport {
        bytes_freed: det.total_bytes_freed,
        files_deleted: det.total_files_deleted,
        files_skipped_in_use: det.total_files_skipped,
        recycle_bin_emptied: selected.iter().any(|t| t.is_recycle_bin),
        errors: det.errors,
    }
}

#[cfg(windows)]
fn query_recycle_bin() -> (u64, u32) {
    use windows::core::PCWSTR;
    use windows::Win32::UI::Shell::{SHQueryRecycleBinW, SHQUERYRBINFO};

    let mut info = SHQUERYRBINFO {
        cbSize: std::mem::size_of::<SHQUERYRBINFO>() as u32,
        ..Default::default()
    };
    unsafe {
        if SHQueryRecycleBinW(PCWSTR::null(), &mut info).is_ok() {
            (info.i64Size.max(0) as u64, info.i64NumItems.max(0) as u32)
        } else {
            (0, 0)
        }
    }
}

#[cfg(not(windows))]
fn query_recycle_bin() -> (u64, u32) {
    (0, 0)
}

#[cfg(windows)]
fn empty_recycle_bin() -> bool {
    use windows::core::PCWSTR;
    use windows::Win32::UI::Shell::{
        SHEmptyRecycleBinW, SHERB_NOCONFIRMATION, SHERB_NOPROGRESSUI, SHERB_NOSOUND,
    };

    unsafe {
        SHEmptyRecycleBinW(
            None,
            PCWSTR::null(),
            SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND,
        )
        .is_ok()
    }
}

#[cfg(not(windows))]
fn empty_recycle_bin() -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn browser_denylist_protects_passwords_bookmarks_wallets_and_places() {
        assert!(is_browser_protected_path(Path::new(
            r"C:\Users\J\AppData\Local\Google\Chrome\User Data\Default\Login Data"
        )));
        assert!(is_browser_protected_path(Path::new(
            r"C:\Users\J\AppData\Local\Google\Chrome\User Data\Default\IndexedDB\metamask"
        )));
        assert!(is_browser_protected_path(Path::new(
            r"C:\Users\J\AppData\Roaming\Mozilla\Firefox\Profiles\abc.default\places.sqlite"
        )));
        assert!(is_browser_protected_path(Path::new(
            r"C:\Users\J\AppData\Roaming\Mozilla\Firefox\Profiles\abc.default\key4.db"
        )));
        assert!(!is_browser_protected_path(Path::new(
            r"C:\Users\J\AppData\Local\Google\Chrome\User Data\Default\Cache\Cache_Data\f_0001"
        )));
    }
}
