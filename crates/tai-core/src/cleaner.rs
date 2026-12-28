use crate::config::AppConfig;
use crate::process::{estimate_reclaim, scan_app_groups, AppGroup};
use crate::services::pause_services_smart;
use crate::uac::spawn_unelevated;
use crate::vram::query_system_vram;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Profile {
    AiLocal,
    Gaming,
    QuickClean,
    CleanTest,
}

impl Profile {
    pub fn label(self) -> &'static str {
        match self {
            Profile::AiLocal => "IA Local",
            Profile::Gaming => "Gaming",
            Profile::QuickClean => "Limpieza Rápida",
            Profile::CleanTest => "Prueba Limpia",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Profile::AiLocal => "Windows pelado + purga profunda de kernel (protege Strata/Ollama/llama-server si ya están abiertos).",
            Profile::Gaming => "Cierra bloatware y purga kernel protegiendo Steam/Epic/GamingServices y anti-cheats activos.",
            Profile::QuickClean => "No cierra ninguna aplicación: solo ejecuta purga profunda de kernel (Working Sets, System Cache y Standby List).",
            Profile::CleanTest => "Ignora temporalmente tu lista blanca y protecciones de perfil para ver el 'Antes y Después' real.",
        }
    }

    pub fn closes_processes(self) -> bool {
        !matches!(self, Profile::QuickClean)
    }

    pub fn ignores_user_whitelist(self) -> bool {
        matches!(self, Profile::CleanTest)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavedApp {
    pub display_name: String,
    pub exe_name: String,
    pub exe_path: String,
}

#[derive(Debug, Clone, Default)]
pub struct MemorySnapshot {
    pub ram_total_bytes: u64,
    pub ram_used_bytes: u64,
    pub ram_available_bytes: u64,
    pub free_zero_bytes: u64,
    pub standby_bytes: u64,
    pub vram_total_bytes: u64,
    pub vram_used_bytes: u64,
    pub gpu_name: String,
}

#[derive(Debug, Clone)]
pub struct CleanReport {
    pub dry_run: bool,
    pub profile: Profile,
    pub before: MemorySnapshot,
    pub after: MemorySnapshot,
    pub apps_closed: usize,
    pub processes_closed: usize,
    pub estimated_ram_bytes: u64,
    pub estimated_vram_bytes: u64,
    pub working_sets_trimmed: usize,
    pub kernel_ws_emptied: bool,
    pub system_cache_flushed: bool,
    pub standby_purged: bool,
    pub explorer_restarted: bool,
    pub uwp_suspended_pids: Vec<u32>,
    pub paused_services: Vec<String>,
    pub log_path: String,
    pub saved_apps: Vec<SavedApp>,
    pub notes: Vec<String>,
}

impl CleanReport {
    pub fn ram_freed_bytes(&self) -> u64 {
        if self.dry_run {
            self.estimated_ram_bytes
        } else {
            self.after
                .ram_available_bytes
                .saturating_sub(self.before.ram_available_bytes)
        }
    }

    pub fn vram_freed_bytes(&self) -> u64 {
        if self.dry_run {
            self.estimated_vram_bytes
        } else {
            self.before
                .vram_used_bytes
                .saturating_sub(self.after.vram_used_bytes)
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct CommitChargeInfo {
    pub commit_used_bytes: u64,
    pub commit_limit_bytes: u64,
    pub system_cache_bytes: u64,
    pub commit_pct: f32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryListKind {
    WorkingSets,
    SystemFileCache,
    ModifiedList,
    StandbyList,
}

impl MemoryListKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::WorkingSets => "Working Sets de procesos",
            Self::SystemFileCache => "Caché de archivos del sistema",
            Self::ModifiedList => "Lista de páginas modificadas",
            Self::StandbyList => "Standby List (Caché RAM)",
        }
    }
}

#[derive(Debug, Clone)]
pub struct GranularPurgeResult {
    pub kind: MemoryListKind,
    pub success: bool,
    pub ram_freed_bytes: u64,
    pub standby_freed_bytes: u64,
    pub message: String,
}

/// Queries live Windows Commit Charge and System Cache via `K32GetPerformanceInfo`.
#[cfg(windows)]
pub fn query_commit_charge() -> CommitChargeInfo {
    use windows::Win32::System::ProcessStatus::{K32GetPerformanceInfo, PERFORMANCE_INFORMATION};

    let mut info = PERFORMANCE_INFORMATION {
        cb: std::mem::size_of::<PERFORMANCE_INFORMATION>() as u32,
        ..Default::default()
    };
    let ok = unsafe { K32GetPerformanceInfo(&mut info, info.cb).as_bool() };
    if !ok || info.PageSize == 0 {
        return CommitChargeInfo::default();
    }
    let ps = info.PageSize as u64;
    let used = (info.CommitTotal as u64).saturating_mul(ps);
    let limit = (info.CommitLimit as u64).saturating_mul(ps);
    let cache = (info.SystemCache as u64).saturating_mul(ps);
    let pct = if limit > 0 {
        ((used as f64 / limit as f64) * 100.0).clamp(0.0, 100.0) as f32
    } else {
        0.0
    };
    CommitChargeInfo {
        commit_used_bytes: used,
        commit_limit_bytes: limit,
        system_cache_bytes: cache,
        commit_pct: pct,
    }
}

#[cfg(not(windows))]
pub fn query_commit_charge() -> CommitChargeInfo {
    CommitChargeInfo::default()
}

/// Executes a targeted kernel purge on a single Windows memory list and measures the exact delta.
#[cfg(windows)]
pub fn purge_single_memory_list(kind: MemoryListKind) -> GranularPurgeResult {
    let _ = init_privileges();
    let before = capture_memory_snapshot();
    let nt_cmd = |mut cmd: u32| -> bool {
        call_nt_set_system_info(80, &mut cmd as *mut u32 as *mut core::ffi::c_void, 4) == 0
    };
    let ok = match kind {
        MemoryListKind::WorkingSets => nt_cmd(2), // MemoryEmptyWorkingSets
        MemoryListKind::SystemFileCache => flush_system_file_cache(),
        MemoryListKind::ModifiedList => nt_cmd(3), // MemoryFlushModifiedList
        MemoryListKind::StandbyList => nt_cmd(4),  // MemoryPurgeStandbyList
    };
    std::thread::sleep(Duration::from_millis(120));
    let after = capture_memory_snapshot();
    let ram_freed = after
        .ram_available_bytes
        .saturating_sub(before.ram_available_bytes);
    let standby_freed = before.standby_bytes.saturating_sub(after.standby_bytes);

    let msg = if ok {
        format!(
            "{} purgada: +{} RAM disponible · -{} Standby.",
            kind.label(),
            crate::format_bytes(ram_freed),
            crate::format_bytes(standby_freed)
        )
    } else {
        format!(
            "No se pudo purgar {} (requiere privilegios de Administrador).",
            kind.label()
        )
    };
    GranularPurgeResult {
        kind,
        success: ok,
        ram_freed_bytes: ram_freed,
        standby_freed_bytes: standby_freed,
        message: msg,
    }
}

#[cfg(not(windows))]
pub fn purge_single_memory_list(kind: MemoryListKind) -> GranularPurgeResult {
    GranularPurgeResult {
        kind,
        success: false,
        ram_freed_bytes: 0,
        standby_freed_bytes: 0,
        message: "Solo disponible en Windows".into(),
    }
}

#[cfg(windows)]
pub fn capture_memory_snapshot() -> MemorySnapshot {
    use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};

    let mut snap = MemorySnapshot::default();
    unsafe {
        let mut status = MEMORYSTATUSEX::default();
        status.dwLength = std::mem::size_of::<MEMORYSTATUSEX>() as u32;
        if GlobalMemoryStatusEx(&mut status).is_ok() {
            snap.ram_total_bytes = status.ullTotalPhys;
            snap.ram_available_bytes = status.ullAvailPhys;
            snap.ram_used_bytes = status.ullTotalPhys.saturating_sub(status.ullAvailPhys);
        }
    }

    let vram = query_system_vram();
    snap.vram_total_bytes = vram.total_bytes;
    snap.vram_used_bytes = vram.used_bytes;
    snap.gpu_name = vram.adapter_name;
    let (free_zero, standby) = crate::guardian::query_memory_lists();
    snap.free_zero_bytes = free_zero;
    snap.standby_bytes = standby;
    snap
}

#[cfg(not(windows))]
pub fn capture_memory_snapshot() -> MemorySnapshot {
    MemorySnapshot::default()
}

#[cfg(windows)]
pub fn is_elevated() -> bool {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token = windows::Win32::Foundation::HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elev = TOKEN_ELEVATION::default();
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elev as *mut _ as *mut _),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
        .is_ok();
        let _ = CloseHandle(token);
        ok && elev.TokenIsElevated != 0
    }
}

#[cfg(not(windows))]
pub fn is_elevated() -> bool {
    false
}

/// Enables all required kernel/process privileges once at startup (when elevated).
pub fn init_privileges() -> (bool, bool, bool) {
    if !is_elevated() {
        return (false, false, false);
    }
    (
        enable_privilege("SeDebugPrivilege"),
        enable_privilege("SeProfileSingleProcessPrivilege"),
        enable_privilege("SeIncreaseQuotaPrivilege"),
    )
}

/// Enables a Windows token privilege and checks `GetLastError() == ERROR_SUCCESS`
/// (avoiding the classic `ERROR_NOT_ALL_ASSIGNED` false positive).
#[cfg(windows)]
pub fn enable_privilege(name: &str) -> bool {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, GetLastError, ERROR_SUCCESS};
    use windows::Win32::Security::{
        AdjustTokenPrivileges, LookupPrivilegeValueW, LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED,
        TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token = windows::Win32::Foundation::HANDLE::default();
        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        )
        .is_err()
        {
            return false;
        }
        let priv_w: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
        let mut luid = windows::Win32::Foundation::LUID::default();
        let ok = if LookupPrivilegeValueW(PCWSTR::null(), PCWSTR(priv_w.as_ptr()), &mut luid).is_ok()
        {
            let tp = TOKEN_PRIVILEGES {
                PrivilegeCount: 1,
                Privileges: [LUID_AND_ATTRIBUTES {
                    Luid: luid,
                    Attributes: SE_PRIVILEGE_ENABLED,
                }],
            };
            AdjustTokenPrivileges(token, false, Some(&tp), 0, None, None).is_ok()
                && GetLastError() == ERROR_SUCCESS
        } else {
            false
        };
        let _ = CloseHandle(token);
        ok
    }
}

#[cfg(not(windows))]
pub fn enable_privilege(_name: &str) -> bool {
    false
}

/// Executes (or simulates via `dry_run`) a full cleaning pass.
pub fn run_clean(config: &AppConfig, profile: Profile, dry_run: bool) -> CleanReport {
    run_clean_with_exclusions(config, profile, dry_run, &HashSet::new(), &HashSet::new())
}

/// Executes a cleaning pass while respecting one-shot exclusions chosen by the user
/// (e.g. keeping Tailscale, AnyDesk, SteelSeries GG, or MSI Afterburner alive during Max Release).
pub fn run_clean_with_exclusions(
    config: &AppConfig,
    profile: Profile,
    dry_run: bool,
    extra_keep_exes: &HashSet<String>,
    extra_skip_services: &HashSet<String>,
) -> CleanReport {
    let elevated = is_elevated();
    let (p_dbg, p_prof, p_quota) = init_privileges();

    let before = capture_memory_snapshot();
    let groups = scan_app_groups(config);
    let est = estimate_reclaim(&groups, profile);

    let mut notes = Vec::new();
    let mut saved_apps = Vec::new();
    let mut apps_closed = 0usize;
    let mut processes_closed = 0usize;

    if dry_run {
        if profile.closes_processes() {
            apps_closed = est.app_count;
            processes_closed = est.process_count;
            notes.push(format!(
                "Simulación (Dry-Run): se cerrarían {} apps ({} procesos) liberando aprox. {} RAM y {} VRAM.",
                est.app_count,
                est.process_count,
                crate::format_bytes(est.ram_bytes),
                crate::format_bytes(est.vram_bytes),
            ));
        } else {
            notes.push("Simulación (Dry-Run): Limpieza Rápida no cierra apps; ejecuta purga profunda de kernel.".into());
        }
        if !elevated {
            notes.push("Pulsa «Elevar a Admin (UAC)» para habilitar la purga profunda de kernel.".into());
        }
        return CleanReport {
            dry_run: true,
            profile,
            before: before.clone(),
            after: before,
            apps_closed,
            processes_closed,
            estimated_ram_bytes: est.ram_bytes,
            estimated_vram_bytes: est.vram_bytes,
            working_sets_trimmed: 0,
            kernel_ws_emptied: false,
            system_cache_flushed: false,
            standby_purged: false,
            explorer_restarted: false,
            uwp_suspended_pids: Vec::new(),
            paused_services: Vec::new(),
            log_path: String::new(),
            saved_apps,
            notes,
        };
    }

    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut log_lines: Vec<String> = Vec::new();
    log_lines.push(format!(
        "=== TAI Booster Clean [ts={}] Profile={} Elevated={} (SeDebug={}, SeProf={}, SeQuota={}) ===",
        ts,
        profile.label(),
        elevated,
        p_dbg,
        p_prof,
        p_quota
    ));
    log_lines.push(format!(
        "Before RAM used: {} / {} ({} free) | Before VRAM: {} / {}",
        crate::format_bytes(before.ram_used_bytes),
        crate::format_bytes(before.ram_total_bytes),
        crate::format_bytes(before.ram_available_bytes),
        crate::format_bytes(before.vram_used_bytes),
        crate::format_bytes(before.vram_total_bytes),
    ));

    // Collect target groups, respecting any one-shot exclusions chosen in the Max Release modal.
    let targets: Vec<&AppGroup> = if profile.closes_processes() {
        groups
            .iter()
            .filter(|g| {
                g.will_be_closed(profile)
                    && !extra_keep_exes.contains(&g.exe_name.to_ascii_lowercase())
            })
            .collect()
    } else {
        Vec::new()
    };

    let mut target_s0_pids: HashSet<u32> = HashSet::new();
    for g in &targets {
        if g.session_id == 0 {
            for &pid in &g.pids {
                target_s0_pids.insert(pid);
            }
        }
    }

    // Step 0: Cleanly stop non-essential & target third-party services via SCM BEFORE terminating processes
    let paused_services = if config.pause_background_services && elevated {
        let keep_gaming = matches!(profile, Profile::Gaming);
        let mut all_skip_services = extra_skip_services.clone();
        if !profile.ignores_user_whitelist() {
            all_skip_services.extend(crate::notable::services_for_whitelisted_exes(
                &config.user_whitelist,
            ));
        }
        let svcs = pause_services_smart(keep_gaming, &target_s0_pids, &all_skip_services);
        log_lines.push(format!("SCM services stopped ({}): {:?}", svcs.len(), svcs));
        svcs
    } else {
        Vec::new()
    };

    // Step 1: Close target applications (desktop apps + any remaining third-party Session 0 workers)
    if profile.closes_processes() {
        let mut target_pids: HashSet<u32> = HashSet::new();
        for g in &targets {
            if g.is_restorable_desktop_app() {
                if let Some(path) = &g.exe_path {
                    saved_apps.push(SavedApp {
                        display_name: g.display_name.clone(),
                        exe_name: g.exe_name.clone(),
                        exe_path: path.clone(),
                    });
                }
            }
            for &pid in &g.pids {
                target_pids.insert(pid);
            }
        }

        if config.graceful_close_first && !target_pids.is_empty() {
            // Only wait on PIDs that actually had a top-level window receiving WM_CLOSE (saves ~700ms!)
            let signaled = send_wm_close_to_pids(&target_pids);
            if !signaled.is_empty() {
                wait_for_pids_exit(&signaled, Duration::from_millis(850));
            }
        }

        let mut terminated_pids = HashSet::new();
        for g in &targets {
            let mut closed_in_group = 0usize;
            let mut failed_in_group = 0usize;
            for &pid in &g.pids {
                if terminate_pid_if_alive(pid, 1) {
                    closed_in_group += 1;
                    terminated_pids.insert(pid);
                } else {
                    failed_in_group += 1;
                }
            }
            log_lines.push(format!(
                "  App {:28} S{} RAM={:>8} VRAM={:>8} -> closed={}/{} (failed={})",
                g.exe_name,
                g.session_id,
                crate::format_bytes(g.total_ram_bytes),
                crate::format_bytes(g.total_vram_bytes),
                closed_in_group,
                g.pids.len(),
                failed_in_group
            ));
            if closed_in_group > 0 {
                apps_closed += 1;
                processes_closed += closed_in_group;
            }
        }

        // Wait up to 600ms for terminated processes to finish releasing kernel pages & WDDM VRAM contexts
        if !terminated_pids.is_empty() {
            wait_for_pids_exit(&terminated_pids, Duration::from_millis(600));
        }
    }

    // Step 1b: Optionally restart explorer.exe (safely preserving standard user token!)
    let explorer_restarted = if profile.closes_processes() && config.restart_explorer {
        let ok = restart_explorer_process();
        log_lines.push(format!("Restart explorer.exe: {}", ok));
        ok
    } else {
        false
    };

    // Step 1c: Freeze auto-respawning UWP shell hosts (SearchHost, Widgets, LockApp)
    // via NtSuspendProcess + EmptyWorkingSet so Windows cannot respawn them into VRAM!
    let uwp_suspended_pids = if profile.closes_processes() && config.restart_explorer && elevated {
        let pids = suspend_respawning_uwp_hosts();
        if !pids.is_empty() {
            log_lines.push(format!("Suspended auto-respawn UWP hosts: {:?}", pids));
        }
        pids
    } else {
        Vec::new()
    };

    // Step 2: Optimal kernel memory purge sequence (2 passes)
    let mut working_sets_trimmed = 0usize;
    let mut kernel_ws_emptied = false;
    let mut system_cache_flushed = false;
    let mut standby_purged = false;
    let mut pages_combined = false;

    if config.trim_working_sets || config.purge_standby_list {
        if elevated {
            // Optimal order: Combine -> SystemFileCache -> EmptyWorkingSets -> wait -> FlushModified -> PurgeStandby (x2)
            pages_combined = combine_physical_memory_pages();
            for pass in 0..2 {
                if config.trim_working_sets {
                    if flush_system_file_cache() {
                        system_cache_flushed = true;
                    }
                    if kernel_empty_all_working_sets() {
                        kernel_ws_emptied = true;
                    }
                }
                if config.purge_standby_list {
                    std::thread::sleep(Duration::from_millis(160));
                    if purge_standby_and_modified_lists() {
                        standby_purged = true;
                    }
                }
                if pass == 0 {
                    std::thread::sleep(Duration::from_millis(200));
                }
            }
        } else {
            if config.trim_working_sets {
                working_sets_trimmed = trim_all_working_sets();
            }
            notes.push("AVISO: Sin permisos de Administrador Windows bloquea la purga de kernel. Pulsa «Elevar a Admin (UAC)».".into());
        }
    }

    std::thread::sleep(Duration::from_millis(350));
    let after = capture_memory_snapshot();

    log_lines.push(format!(
        "Kernel results -> Combined={} | SysCache={} | KernelWS={} | Standby={} | FallbackUserWS={}",
        pages_combined, system_cache_flushed, kernel_ws_emptied, standby_purged, working_sets_trimmed
    ));
    log_lines.push(format!(
        "After  RAM used: {} / {} ({} free) | After  VRAM: {} / {}",
        crate::format_bytes(after.ram_used_bytes),
        crate::format_bytes(after.ram_total_bytes),
        crate::format_bytes(after.ram_available_bytes),
        crate::format_bytes(after.vram_used_bytes),
        crate::format_bytes(after.vram_total_bytes),
    ));
    let log_path = append_clean_log(&log_lines);

    CleanReport {
        dry_run: false,
        profile,
        before,
        after,
        apps_closed,
        processes_closed,
        estimated_ram_bytes: est.ram_bytes,
        estimated_vram_bytes: est.vram_bytes,
        working_sets_trimmed,
        kernel_ws_emptied,
        system_cache_flushed,
        standby_purged,
        explorer_restarted,
        uwp_suspended_pids,
        paused_services,
        log_path,
        saved_apps,
        notes,
    }
}

/// Relaunches saved desktop applications with standard (unelevated) user token and proper working directory.
pub fn restore_session(apps: &[SavedApp]) -> usize {
    let mut launched = 0usize;
    let mut seen = HashSet::new();
    for app in apps {
        let key = app.exe_path.to_ascii_lowercase();
        if !seen.insert(key) {
            continue;
        }
        if std::path::Path::new(&app.exe_path).exists() {
            #[cfg(windows)]
            {
                if let Ok(opt_h) = spawn_unelevated(&app.exe_path, "") {
                    if let Some(h) = opt_h {
                        unsafe {
                            let _ = windows::Win32::Foundation::CloseHandle(h);
                        }
                    }
                    launched += 1;
                }
            }
            #[cfg(not(windows))]
            {
                if std::process::Command::new(&app.exe_path).spawn().is_ok() {
                    launched += 1;
                }
            }
        }
    }
    launched
}

#[cfg(windows)]
fn send_wm_close_to_pids(pids: &HashSet<u32>) -> HashSet<u32> {
    use windows::Win32::Foundation::{BOOL, HWND, LPARAM, WPARAM};
    use windows::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetWindowThreadProcessId, PostMessageW, WM_CLOSE,
    };

    struct Ctx<'a> {
        targets: &'a HashSet<u32>,
        signaled: HashSet<u32>,
    }

    unsafe extern "system" fn enum_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let ctx = &mut *(lparam.0 as *mut Ctx<'_>);
        let mut wpid = 0u32;
        GetWindowThreadProcessId(hwnd, Some(&mut wpid));
        if ctx.targets.contains(&wpid) {
            if PostMessageW(hwnd, WM_CLOSE, WPARAM(0), LPARAM(0)).is_ok() {
                ctx.signaled.insert(wpid);
            }
        }
        BOOL(1)
    }

    let mut ctx = Ctx {
        targets: pids,
        signaled: HashSet::new(),
    };
    unsafe {
        let _ = EnumWindows(Some(enum_cb), LPARAM(&mut ctx as *mut _ as isize));
    }
    ctx.signaled
}

#[cfg(not(windows))]
fn send_wm_close_to_pids(_pids: &HashSet<u32>) -> HashSet<u32> {
    HashSet::new()
}

#[cfg(windows)]
fn wait_for_pids_exit(pids: &HashSet<u32>, max_wait: Duration) {
    use windows::Win32::Foundation::{CloseHandle, STILL_ACTIVE};
    use windows::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    let deadline = Instant::now() + max_wait;
    while Instant::now() < deadline {
        let mut any_alive = false;
        for &pid in pids {
            unsafe {
                if let Ok(h) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
                    let mut code = 0u32;
                    if GetExitCodeProcess(h, &mut code).is_ok() && code == STILL_ACTIVE.0 as u32 {
                        any_alive = true;
                    }
                    let _ = CloseHandle(h);
                }
            }
            if any_alive {
                break;
            }
        }
        if !any_alive {
            break;
        }
        std::thread::sleep(Duration::from_millis(60));
    }
}

#[cfg(not(windows))]
fn wait_for_pids_exit(_pids: &HashSet<u32>, _max_wait: Duration) {}

#[cfg(windows)]
fn terminate_pid_if_alive(pid: u32, exit_code: u32) -> bool {
    use windows::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_INVALID_PARAMETER, STILL_ACTIVE,
    };
    use windows::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, TerminateProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        PROCESS_TERMINATE,
    };

    unsafe {
        let handle = match OpenProcess(
            PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION,
            false,
            pid,
        ) {
            Ok(h) => h,
            Err(_) => {
                // ERROR_INVALID_PARAMETER means the process already exited cleanly (e.g. via SCM or WM_CLOSE)
                return GetLastError() == ERROR_INVALID_PARAMETER;
            }
        };
        let mut code = 0u32;
        let alive =
            GetExitCodeProcess(handle, &mut code).is_ok() && code == STILL_ACTIVE.0 as u32;
        let ok = if alive {
            TerminateProcess(handle, exit_code).is_ok()
        } else {
            true
        };
        let _ = CloseHandle(handle);
        ok
    }
}

#[cfg(not(windows))]
fn terminate_pid_if_alive(_pid: u32, _exit_code: u32) -> bool {
    false
}

#[cfg(windows)]
fn trim_all_working_sets() -> usize {
    use windows::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::ProcessStatus::K32EmptyWorkingSet;
    use windows::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_QUOTA,
    };

    let mut count = 0usize;
    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return 0;
        };
        if snap == INVALID_HANDLE_VALUE {
            return 0;
        }
        let mut entry = PROCESSENTRY32W::default();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut entry).is_ok() {
            loop {
                let pid = entry.th32ProcessID;
                if pid > 4 {
                    if let Ok(h) = OpenProcess(
                        PROCESS_SET_QUOTA | PROCESS_QUERY_LIMITED_INFORMATION,
                        false,
                        pid,
                    ) {
                        if K32EmptyWorkingSet(h).as_bool() {
                            count += 1;
                        }
                        let _ = CloseHandle(h);
                    }
                }
                if Process32NextW(snap, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
    }
    count
}

#[cfg(not(windows))]
fn trim_all_working_sets() -> usize {
    0
}

#[cfg(windows)]
fn call_nt_set_system_info(info_class: u32, payload: *mut core::ffi::c_void, len: u32) -> i32 {
    use windows::core::{PCSTR, PCWSTR};
    use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};

    unsafe {
        let ntdll_name: Vec<u16> = "ntdll.dll\0".encode_utf16().collect();
        let Ok(ntdll) = GetModuleHandleW(PCWSTR(ntdll_name.as_ptr())) else {
            return -1;
        };
        let Some(proc) = GetProcAddress(ntdll, PCSTR(b"NtSetSystemInformation\0".as_ptr())) else {
            return -1;
        };
        type NtSetSystemInformationFn =
            unsafe extern "system" fn(u32, *mut core::ffi::c_void, u32) -> i32;
        let nt_set: NtSetSystemInformationFn = std::mem::transmute(proc);
        nt_set(info_class, payload, len)
    }
}

#[cfg(windows)]
fn kernel_empty_all_working_sets() -> bool {
    const SYSTEM_MEMORY_LIST_INFORMATION: u32 = 80;
    let mut cmd_empty_ws: u32 = 2;
    call_nt_set_system_info(
        SYSTEM_MEMORY_LIST_INFORMATION,
        &mut cmd_empty_ws as *mut _ as *mut _,
        std::mem::size_of::<u32>() as u32,
    ) == 0
}

#[cfg(not(windows))]
fn kernel_empty_all_working_sets() -> bool {
    false
}

#[cfg(windows)]
fn flush_system_file_cache() -> bool {
    use windows::Win32::System::Memory::SetSystemFileCacheSize;
    unsafe { SetSystemFileCacheSize(usize::MAX, usize::MAX, 0).is_ok() }
}

#[cfg(not(windows))]
fn flush_system_file_cache() -> bool {
    false
}

#[cfg(windows)]
fn purge_standby_and_modified_lists() -> bool {
    const SYSTEM_MEMORY_LIST_INFORMATION: u32 = 80;
    let mut any_ok = false;
    for mut cmd in [3u32, 4u32, 5u32] {
        if call_nt_set_system_info(
            SYSTEM_MEMORY_LIST_INFORMATION,
            &mut cmd as *mut _ as *mut _,
            std::mem::size_of::<u32>() as u32,
        ) == 0
        {
            any_ok = true;
        }
    }
    any_ok
}

#[cfg(not(windows))]
fn purge_standby_and_modified_lists() -> bool {
    false
}

#[cfg(windows)]
fn combine_physical_memory_pages() -> bool {
    #[repr(C)]
    struct MemoryCombineInfoEx {
        handle: usize,
        pages_combined: usize,
        flags: u32,
    }
    const SYSTEM_COMBINE_PHYSICAL_MEMORY_INFORMATION: u32 = 130;
    let mut info = MemoryCombineInfoEx {
        handle: 0,
        pages_combined: 0,
        flags: 0,
    };
    call_nt_set_system_info(
        SYSTEM_COMBINE_PHYSICAL_MEMORY_INFORMATION,
        &mut info as *mut _ as *mut _,
        std::mem::size_of::<MemoryCombineInfoEx>() as u32,
    ) == 0
}

/// Public silent Standby-ONLY purge (cmd = 4, NO Modified-list disk writes!) used by live ISLC Guardian.
pub fn purge_standby_only() -> bool {
    if !is_elevated() {
        return false;
    }
    const SYSTEM_MEMORY_LIST_INFORMATION: u32 = 80;
    let mut cmd_purge_standby: u32 = 4;
    call_nt_set_system_info(
        SYSTEM_MEMORY_LIST_INFORMATION,
        &mut cmd_purge_standby as *mut _ as *mut _,
        std::mem::size_of::<u32>() as u32,
    ) == 0
}

/// Safety sweep called at startup and exit: resumes any suspended `SearchHost.exe`/`Widgets.exe`/`LockApp.exe`
/// by executable name (zero PID-recycling risk!) so Windows Start Search never stays frozen.
#[cfg(windows)]
pub fn resume_all_suspended_uwp_by_name() -> usize {
    use windows::core::{PCSTR, PCWSTR};
    use windows::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    use windows::Win32::System::Threading::{OpenProcess, PROCESS_SUSPEND_RESUME};

    const UWP_HOSTS: &[&str] = &[
        "searchhost.exe",
        "searchapp.exe",
        "widgets.exe",
        "lockapp.exe",
    ];
    let mut resumed = 0usize;
    unsafe {
        let ntdll_w: Vec<u16> = "ntdll.dll\0".encode_utf16().collect();
        let Ok(ntdll) = GetModuleHandleW(PCWSTR(ntdll_w.as_ptr())) else {
            return 0;
        };
        let Some(proc) = GetProcAddress(ntdll, PCSTR(b"NtResumeProcess\0".as_ptr())) else {
            return 0;
        };
        type NtResumeProcessFn = unsafe extern "system" fn(HANDLE) -> i32;
        let nt_resume: NtResumeProcessFn = std::mem::transmute(proc);

        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return 0;
        };
        if snap == INVALID_HANDLE_VALUE {
            return 0;
        }
        let mut entry = PROCESSENTRY32W::default();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut entry).is_ok() {
            loop {
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = String::from_utf16_lossy(&entry.szExeFile[..len]).to_ascii_lowercase();
                if UWP_HOSTS.contains(&name.as_str()) {
                    if let Ok(h) = OpenProcess(PROCESS_SUSPEND_RESUME, false, entry.th32ProcessID) {
                        if nt_resume(h) == 0 {
                            resumed += 1;
                        }
                        let _ = CloseHandle(h);
                    }
                }
                if Process32NextW(snap, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
    }
    resumed
}

#[cfg(not(windows))]
pub fn resume_all_suspended_uwp_by_name() -> usize {
    0
}

/// Suspends known auto-respawning Windows UWP hosts (`SearchHost`, `Widgets`, `LockApp`)
/// and trims their Working Sets to <1 MB so DcomLaunch/PLM does not respawn them into VRAM.
#[cfg(windows)]
fn suspend_respawning_uwp_hosts() -> Vec<u32> {
    use windows::core::{PCSTR, PCWSTR};
    use windows::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    use windows::Win32::System::ProcessStatus::K32EmptyWorkingSet;
    use windows::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_QUOTA, PROCESS_SUSPEND_RESUME,
    };

    const UWP_HOSTS: &[&str] = &[
        "searchhost.exe",
        "searchapp.exe",
        "widgets.exe",
        "lockapp.exe",
    ];

    let mut suspended = Vec::new();
    unsafe {
        let ntdll_w: Vec<u16> = "ntdll.dll\0".encode_utf16().collect();
        let Ok(ntdll) = GetModuleHandleW(PCWSTR(ntdll_w.as_ptr())) else {
            return suspended;
        };
        let Some(proc) = GetProcAddress(ntdll, PCSTR(b"NtSuspendProcess\0".as_ptr())) else {
            return suspended;
        };
        type NtSuspendProcessFn = unsafe extern "system" fn(HANDLE) -> i32;
        let nt_suspend: NtSuspendProcessFn = std::mem::transmute(proc);

        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return suspended;
        };
        if snap == INVALID_HANDLE_VALUE {
            return suspended;
        }
        let mut entry = PROCESSENTRY32W::default();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut entry).is_ok() {
            loop {
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = String::from_utf16_lossy(&entry.szExeFile[..len]).to_ascii_lowercase();
                if UWP_HOSTS.contains(&name.as_str()) {
                    let pid = entry.th32ProcessID;
                    if let Ok(h) = OpenProcess(
                        PROCESS_SUSPEND_RESUME
                            | PROCESS_SET_QUOTA
                            | PROCESS_QUERY_LIMITED_INFORMATION,
                        false,
                        pid,
                    ) {
                        if nt_suspend(h) == 0 {
                            let _ = K32EmptyWorkingSet(h);
                            suspended.push(pid);
                        }
                        let _ = CloseHandle(h);
                    }
                }
                if Process32NextW(snap, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
    }
    suspended
}

#[cfg(not(windows))]
fn suspend_respawning_uwp_hosts() -> Vec<u32> {
    Vec::new()
}

/// Resumes UWP hosts previously suspended by `suspend_respawning_uwp_hosts()`.
#[cfg(windows)]
pub fn resume_suspended_pids(pids: &[u32]) -> usize {
    use windows::core::{PCSTR, PCWSTR};
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    use windows::Win32::System::Threading::{OpenProcess, PROCESS_SUSPEND_RESUME};

    if pids.is_empty() {
        return 0;
    }
    let mut resumed = 0usize;
    unsafe {
        let ntdll_w: Vec<u16> = "ntdll.dll\0".encode_utf16().collect();
        let Ok(ntdll) = GetModuleHandleW(PCWSTR(ntdll_w.as_ptr())) else {
            return 0;
        };
        let Some(proc) = GetProcAddress(ntdll, PCSTR(b"NtResumeProcess\0".as_ptr())) else {
            return 0;
        };
        type NtResumeProcessFn = unsafe extern "system" fn(HANDLE) -> i32;
        let nt_resume: NtResumeProcessFn = std::mem::transmute(proc);

        for &pid in pids {
            if let Ok(h) = OpenProcess(PROCESS_SUSPEND_RESUME, false, pid) {
                if nt_resume(h) == 0 {
                    resumed += 1;
                }
                let _ = CloseHandle(h);
            }
        }
    }
    resumed
}

#[cfg(not(windows))]
pub fn resume_suspended_pids(_pids: &[u32]) -> usize {
    0
}

#[cfg(not(windows))]
fn combine_physical_memory_pages() -> bool {
    false
}

/// Safely restarts `explorer.exe`: terminates with exit code 1 so `winlogon`'s AutoRestartShell
/// relaunches it with the standard unelevated user token, polls up to 1.5s to confirm it's back,
/// and only spawns it manually (unelevated!) if AutoRestartShell is disabled.
#[cfg(windows)]
fn restart_explorer_process() -> bool {
    let old_pids = find_explorer_pids();
    if old_pids.is_empty() {
        return false;
    }

    let mut killed = false;
    for &pid in &old_pids {
        if terminate_pid_if_alive(pid, 1) {
            killed = true;
        }
    }
    if !killed {
        return false;
    }

    // Poll up to 1.5s to let winlogon auto-restart explorer.exe with its normal medium token
    let deadline = Instant::now() + Duration::from_millis(1500);
    while Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(120));
        let now_pids = find_explorer_pids();
        if now_pids.iter().any(|p| !old_pids.contains(p)) {
            return true; // winlogon already brought explorer back cleanly!
        }
    }

    // AutoRestartShell disabled: spawn manually unelevated
    let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
    let exp_path = format!("{}\\explorer.exe", sys_root);
    if let Ok(opt_h) = spawn_unelevated(&exp_path, "") {
        if let Some(h) = opt_h {
            unsafe {
                let _ = windows::Win32::Foundation::CloseHandle(h);
            }
        }
    }
    true
}

#[cfg(windows)]
fn find_explorer_pids() -> Vec<u32> {
    use windows::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };

    let mut pids = Vec::new();
    unsafe {
        if let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) {
            if snap != INVALID_HANDLE_VALUE {
                let mut entry = PROCESSENTRY32W::default();
                entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
                if Process32FirstW(snap, &mut entry).is_ok() {
                    loop {
                        let len = entry
                            .szExeFile
                            .iter()
                            .position(|&c| c == 0)
                            .unwrap_or(entry.szExeFile.len());
                        let name = String::from_utf16_lossy(&entry.szExeFile[..len]);
                        if name.eq_ignore_ascii_case("explorer.exe") {
                            pids.push(entry.th32ProcessID);
                        }
                        if Process32NextW(snap, &mut entry).is_err() {
                            break;
                        }
                    }
                }
                let _ = CloseHandle(snap);
            }
        }
    }
    pids
}

#[cfg(not(windows))]
fn restart_explorer_process() -> bool {
    false
}

/// Appends cleaning session logs to `tai-booster.log` (rotates if > 512 KB).
fn append_clean_log(lines: &[String]) -> String {
    use std::io::Write;
    let mut path = AppConfig::config_path();
    path.set_file_name("tai-booster.log");

    if let Ok(meta) = std::fs::metadata(&path) {
        if meta.len() > 512 * 1024 {
            let _ = std::fs::remove_file(&path);
        }
    }

    let body = lines.join("\r\n") + "\r\n\r\n";
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
    {
        let _ = f.write_all(body.as_bytes());
    }
    path.to_string_lossy().to_string()
}
