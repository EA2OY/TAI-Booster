use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RegHive {
    Hkcu,
    Hklm64,
    Hklm32,
}

impl RegHive {
    pub fn header_prefix(self) -> &'static str {
        match self {
            RegHive::Hkcu => "HKEY_CURRENT_USER",
            RegHive::Hklm64 | RegHive::Hklm32 => "HKEY_LOCAL_MACHINE",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SafeRegRule {
    MuiCache,
    AppCompatLayers,
    OrphanFirewallRules,
    OrphanAppPaths,
    OrphanUninstallEntry,
    OrphanSharedDlls,
    OrphanStartupRun,
    OrphanHelpDirs,
    OrphanInstallerFolders,
    OrphanFileExtsOpenWith,
    RecentDocsHistory,
}

impl SafeRegRule {
    pub fn all() -> &'static [SafeRegRule] {
        &[
            Self::MuiCache,
            Self::AppCompatLayers,
            Self::OrphanFirewallRules,
            Self::OrphanAppPaths,
            Self::OrphanUninstallEntry,
            Self::OrphanSharedDlls,
            Self::OrphanStartupRun,
            Self::OrphanHelpDirs,
            Self::OrphanInstallerFolders,
            Self::OrphanFileExtsOpenWith,
            Self::RecentDocsHistory,
        ]
    }

    pub fn id(self) -> &'static str {
        match self {
            Self::MuiCache => "muicache",
            Self::AppCompatLayers => "appcompat",
            Self::OrphanFirewallRules => "firewall",
            Self::OrphanAppPaths => "app_paths",
            Self::OrphanUninstallEntry => "uninstall",
            Self::OrphanSharedDlls => "shared_dlls",
            Self::OrphanStartupRun => "startup_run",
            Self::OrphanHelpDirs => "help_dirs",
            Self::OrphanInstallerFolders => "installer_folders",
            Self::OrphanFileExtsOpenWith => "file_exts",
            Self::RecentDocsHistory => "recent_docs",
        }
    }

    pub fn default_enabled(self) -> bool {
        !matches!(self, Self::RecentDocsHistory)
    }

    pub fn label(self) -> &'static str {
        match self {
            SafeRegRule::MuiCache => "MUICache huérfano",
            SafeRegRule::AppCompatLayers => "Compatibilidad (AppCompat) huérfana",
            SafeRegRule::OrphanFirewallRules => "Reglas de Firewall huérfanas",
            SafeRegRule::OrphanAppPaths => "App Paths huérfanos",
            SafeRegRule::OrphanUninstallEntry => "Entradas de desinstalación huérfanas",
            SafeRegRule::OrphanSharedDlls => "DLLs compartidas faltantes (SharedDLLs)",
            SafeRegRule::OrphanStartupRun => "Ejecución de inicio huérfana (Run)",
            SafeRegRule::OrphanHelpDirs => "Rutas de ayuda HTML huérfanas",
            SafeRegRule::OrphanInstallerFolders => "Carpetas de instaladores ausentes",
            SafeRegRule::OrphanFileExtsOpenWith => "Aplicaciones OpenWith huérfanas",
            SafeRegRule::RecentDocsHistory => "Historial RecentDocs / Ejecutar MRU (Opcional)",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegBackupInfo {
    pub file_name: String,
    pub full_path: PathBuf,
    pub size_bytes: u64,
    pub modified_str: String,
}

/// Lists all transactional `.reg` backups saved in `backup_dir`, newest first.
pub fn list_registry_backups(backup_dir: &Path) -> Vec<RegBackupInfo> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(backup_dir) else {
        return out;
    };
    for e in rd.flatten() {
        let p = e.path();
        if !p
            .extension()
            .and_then(|s| s.to_str())
            .map(|s| s.eq_ignore_ascii_case("reg"))
            .unwrap_or(false)
        {
            continue;
        }
        let meta = std::fs::metadata(&p).ok();
        let size_bytes = meta.as_ref().map(|m| m.len()).unwrap_or(0);
        let ts = meta
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let modified_str = format_ts_compact(ts);
        let file_name = e.file_name().to_string_lossy().to_string();
        out.push(RegBackupInfo {
            file_name,
            full_path: p,
            size_bytes,
            modified_str,
        });
    }
    out.sort_by(|a, b| b.file_name.cmp(&a.file_name));
    out
}

pub fn delete_registry_backup(path: &Path) -> Result<(), String> {
    std::fs::remove_file(path).map_err(|e| format!("No se pudo eliminar backup: {e}"))
}

fn format_ts_compact(secs: u64) -> String {
    if secs == 0 {
        return "—".into();
    }
    let z = (secs / 86_400) as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = if m <= 2 { y + 1 } else { y };
    let rem = secs % 86_400;
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}",
        year,
        m,
        d,
        rem / 3600,
        (rem % 3600) / 60
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum RegDeleteTarget {
    ValueName(String),
    EntireSubkey,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegIssue {
    pub rule: SafeRegRule,
    pub hive: RegHive,
    /// Full subkey path (already including `WOW6432Node` when `hive == Hklm32`).
    pub subkey_path: String,
    pub target: RegDeleteTarget,
    pub referenced_missing_path: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RegCleanReport {
    pub removed_count: usize,
    pub failed_count: usize,
    pub backup_path: String,
    pub error: Option<String>,
}

/// Scans selected safe Registry categories (11 strictly conservative rules verified on `DRIVE_FIXED`).
#[cfg(windows)]
pub fn scan_registry_issues_filtered(enabled_rules: &[SafeRegRule]) -> Vec<RegIssue> {
    let has = |r: SafeRegRule| enabled_rules.contains(&r);
    let mut issues = Vec::new();
    if has(SafeRegRule::MuiCache) {
        scan_muicache(&mut issues);
    }
    if has(SafeRegRule::AppCompatLayers) {
        scan_appcompat_layers(&mut issues);
    }
    if has(SafeRegRule::OrphanFirewallRules) {
        scan_orphan_firewall_rules(&mut issues);
    }
    if has(SafeRegRule::OrphanAppPaths) {
        scan_orphan_app_paths(RegHive::Hkcu, "Software\\Microsoft\\Windows\\CurrentVersion\\App Paths", &mut issues);
        scan_orphan_app_paths(RegHive::Hklm64, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths", &mut issues);
    }
    if has(SafeRegRule::OrphanUninstallEntry) {
        scan_orphan_uninstall(RegHive::Hkcu, "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall", &mut issues);
        scan_orphan_uninstall(RegHive::Hklm64, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall", &mut issues);
        scan_orphan_uninstall(RegHive::Hklm32, "SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall", &mut issues);
    }
    if has(SafeRegRule::OrphanSharedDlls) {
        scan_orphan_shared_dlls(&mut issues);
    }
    if has(SafeRegRule::OrphanStartupRun) {
        scan_orphan_startup_run(&mut issues);
    }
    if has(SafeRegRule::OrphanHelpDirs) {
        scan_orphan_help_dirs(&mut issues);
    }
    if has(SafeRegRule::OrphanInstallerFolders) {
        scan_orphan_installer_folders(&mut issues);
    }
    if has(SafeRegRule::OrphanFileExtsOpenWith) {
        scan_orphan_openwith_apps(&mut issues);
    }
    if has(SafeRegRule::RecentDocsHistory) {
        scan_recent_run_mru(&mut issues);
    }
    issues
}

/// Scans the default safe Registry categories (all except opt-in RecentDocsHistory).
#[cfg(windows)]
pub fn scan_registry_issues() -> Vec<RegIssue> {
    let defaults: Vec<SafeRegRule> = SafeRegRule::all()
        .iter()
        .copied()
        .filter(|r| r.default_enabled())
        .collect();
    scan_registry_issues_filtered(&defaults)
}

#[cfg(not(windows))]
pub fn scan_registry_issues_filtered(_enabled_rules: &[SafeRegRule]) -> Vec<RegIssue> {
    Vec::new()
}

#[cfg(not(windows))]
pub fn scan_registry_issues() -> Vec<RegIssue> {
    Vec::new()
}

#[cfg(windows)]
fn scan_orphan_shared_dlls(out: &mut Vec<RegIssue>) {
    let sub = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\SharedDLLs";
    for (name, _) in enum_reg_all_value_names(RegHive::Hklm64, sub) {
        let low = name.to_ascii_lowercase();
        if low.starts_with("c:\\windows\\") {
            continue;
        }
        if is_confirmed_missing_on_fixed_drive(&name) {
            out.push(RegIssue {
                rule: SafeRegRule::OrphanSharedDlls,
                hive: RegHive::Hklm64,
                subkey_path: sub.into(),
                target: RegDeleteTarget::ValueName(name.clone()),
                referenced_missing_path: name,
            });
        }
    }
}

#[cfg(windows)]
fn scan_orphan_startup_run(out: &mut Vec<RegIssue>) {
    let targets = [
        (RegHive::Hkcu, "Software\\Microsoft\\Windows\\CurrentVersion\\Run"),
        (RegHive::Hklm64, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"),
        (RegHive::Hklm32, "SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run"),
    ];
    for (hive, sub) in targets {
        for (name, val) in enum_reg_string_values(hive, sub) {
            let expanded = expand_env(&val);
            let Some(exe) = extract_exe_path_simple(&expanded) else {
                continue;
            };
            if exe.to_ascii_lowercase().starts_with("c:\\windows\\") {
                continue;
            }
            if is_confirmed_missing_on_fixed_drive(&exe) {
                out.push(RegIssue {
                    rule: SafeRegRule::OrphanStartupRun,
                    hive,
                    subkey_path: sub.into(),
                    target: RegDeleteTarget::ValueName(name),
                    referenced_missing_path: exe,
                });
            }
        }
    }
}

#[cfg(windows)]
fn is_confirmed_missing_path_with_exts(raw_path: &str, allowed_exts: Option<&[&str]>) -> bool {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{
        GetLastError, ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND,
    };
    use windows::Win32::Storage::FileSystem::{
        GetDriveTypeW, GetFileAttributesW, INVALID_FILE_ATTRIBUTES,
    };

    let p = strip_quotes(raw_path);
    let bytes = p.as_bytes();
    if bytes.len() < 4 || bytes[1] != b':' || (bytes[2] != b'\\' && bytes[2] != b'/') {
        return false;
    }
    if let Some(exts) = allowed_exts {
        let lower = p.to_ascii_lowercase();
        if !exts.iter().any(|e| lower.ends_with(e)) {
            return false;
        }
    }
    let root: Vec<u16> = format!("{}:\\\0", bytes[0] as char).encode_utf16().collect();
    if unsafe { GetDriveTypeW(PCWSTR(root.as_ptr())) } != 3 {
        return false;
    }
    let wide: Vec<u16> = p.encode_utf16().chain(Some(0)).collect();
    let attrs = unsafe { GetFileAttributesW(PCWSTR(wide.as_ptr())) };
    if attrs == INVALID_FILE_ATTRIBUTES {
        let err = unsafe { GetLastError() };
        err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND
    } else {
        false
    }
}

#[cfg(windows)]
fn scan_orphan_help_dirs(out: &mut Vec<RegIssue>) {
    let sub = "SOFTWARE\\Microsoft\\Windows\\HTML Help";
    for (name, val) in enum_reg_string_values(RegHive::Hklm64, sub) {
        let dir = expand_env(&val);
        let full = if dir.ends_with('\\') {
            format!("{}{}", dir, name)
        } else {
            format!("{}\\{}", dir, name)
        };
        if full.to_ascii_lowercase().starts_with("c:\\windows\\") {
            continue;
        }
        if is_confirmed_missing_path_with_exts(&full, Some(&[".chm", ".hlp"])) {
            out.push(RegIssue {
                rule: SafeRegRule::OrphanHelpDirs,
                hive: RegHive::Hklm64,
                subkey_path: sub.into(),
                target: RegDeleteTarget::ValueName(name),
                referenced_missing_path: full,
            });
        }
    }
}

#[cfg(windows)]
fn scan_orphan_installer_folders(out: &mut Vec<RegIssue>) {
    let sub = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Installer\\Folders";
    for (name, _) in enum_reg_all_value_names(RegHive::Hklm64, sub) {
        let low = name.to_ascii_lowercase();
        if low.starts_with("c:\\windows\\") || low.starts_with("c:\\programdata\\microsoft\\") {
            continue;
        }
        if is_confirmed_missing_path_with_exts(&name, None) {
            out.push(RegIssue {
                rule: SafeRegRule::OrphanInstallerFolders,
                hive: RegHive::Hklm64,
                subkey_path: sub.into(),
                target: RegDeleteTarget::ValueName(name.clone()),
                referenced_missing_path: name,
            });
        }
    }
}

#[cfg(windows)]
fn scan_orphan_openwith_apps(out: &mut Vec<RegIssue>) {
    let base = "Software\\Classes\\Applications";
    for app in enum_reg_subkeys(RegHive::Hkcu, base) {
        let cmd_sub = format!("{}\\{}\\shell\\open\\command", base, app);
        if let Some(cmd) = read_reg_sz(RegHive::Hkcu, &cmd_sub, "") {
            let expanded = expand_env(&cmd);
            let Some(exe) = extract_exe_path_simple(&expanded) else {
                continue;
            };
            if exe.to_ascii_lowercase().starts_with("c:\\windows\\") {
                continue;
            }
            if is_confirmed_missing_on_fixed_drive(&exe) {
                out.push(RegIssue {
                    rule: SafeRegRule::OrphanFileExtsOpenWith,
                    hive: RegHive::Hkcu,
                    subkey_path: format!("{}\\{}", base, app),
                    target: RegDeleteTarget::EntireSubkey,
                    referenced_missing_path: exe,
                });
            }
        }
    }
}

#[cfg(windows)]
fn scan_recent_run_mru(out: &mut Vec<RegIssue>) {
    let sub = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU";
    let vals = enum_reg_string_values(RegHive::Hkcu, sub);
    let mut added_any = false;
    for (name, val) in &vals {
        if name.eq_ignore_ascii_case("MRUList") {
            continue;
        }
        added_any = true;
        out.push(RegIssue {
            rule: SafeRegRule::RecentDocsHistory,
            hive: RegHive::Hkcu,
            subkey_path: sub.into(),
            target: RegDeleteTarget::ValueName(name.clone()),
            referenced_missing_path: val.trim_end_matches("\\1").to_string(),
        });
    }
    if added_any && vals.iter().any(|(n, _)| n.eq_ignore_ascii_case("MRUList")) {
        out.push(RegIssue {
            rule: SafeRegRule::RecentDocsHistory,
            hive: RegHive::Hkcu,
            subkey_path: sub.into(),
            target: RegDeleteTarget::ValueName("MRUList".into()),
            referenced_missing_path: "Índice MRUList del cuadro Ejecutar".into(),
        });
    }
}

/// Creates a mandatory transactional UTF-16LE `.reg` backup (with `File::sync_all()` verification)
/// BEFORE deleting a single registry value or subkey. Aborts with 0 changes if backup fails!
#[cfg(windows)]
pub fn clean_registry_issues(issues: &[RegIssue], backup_dir: &Path) -> RegCleanReport {
    if issues.is_empty() {
        return RegCleanReport::default();
    }

    let backup_path = match write_reg_backup_utf16le(issues, backup_dir) {
        Ok(p) => p,
        Err(e) => {
            return RegCleanReport {
                error: Some(format!("Backup .reg obligatorio falló (0 cambios aplicados): {e}")),
                ..Default::default()
            };
        }
    };

    let mut removed = 0usize;
    let mut failed = 0usize;

    for issue in issues {
        if delete_single_issue(issue) {
            removed += 1;
        } else {
            failed += 1;
        }
    }

    RegCleanReport {
        removed_count: removed,
        failed_count: failed,
        backup_path: backup_path.to_string_lossy().to_string(),
        error: None,
    }
}

#[cfg(not(windows))]
pub fn clean_registry_issues(_issues: &[RegIssue], _backup_dir: &Path) -> RegCleanReport {
    RegCleanReport::default()
}

/// Restores a previously exported `.reg` backup via native `%SystemRoot%\System32\reg.exe import`.
#[cfg(windows)]
pub fn restore_registry_backup(backup_path: &Path) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;

    if !backup_path.is_file() {
        return Err(format!("No se encontró el archivo de backup: {}", backup_path.display()));
    }
    let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
    let reg_exe = PathBuf::from(sys_root).join("System32").join("reg.exe");

    let status = std::process::Command::new(reg_exe)
        .arg("import")
        .arg(backup_path)
        .arg("/reg:64")
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .map_err(|e| format!("Error ejecutando reg.exe: {e}"))?;

    if status.success() {
        Ok(())
    } else {
        Err(format!("reg.exe import falló con código {:?}", status.code()))
    }
}

#[cfg(not(windows))]
pub fn restore_registry_backup(_backup_path: &Path) -> Result<(), String> {
    Err("Solo disponible en Windows".into())
}

// ===== SAFE RULE SCANNERS =====

#[cfg(windows)]
fn scan_muicache(out: &mut Vec<RegIssue>) {
    let sub = "Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache";
    for (name, _) in enum_reg_string_values(RegHive::Hkcu, sub) {
        if name.starts_with('@') || name == "LangID" {
            continue;
        }
        // MUICache keys look like `C:\Path\app.exe.FriendlyAppName` or `C:\Path\app.exe.ApplicationCompany`
        let clean = name
            .strip_suffix(".FriendlyAppName")
            .or_else(|| name.strip_suffix(".ApplicationCompany"))
            .unwrap_or(&name)
            .to_string();
        if is_confirmed_missing_on_fixed_drive(&clean) {
            out.push(RegIssue {
                rule: SafeRegRule::MuiCache,
                hive: RegHive::Hkcu,
                subkey_path: sub.into(),
                target: RegDeleteTarget::ValueName(name),
                referenced_missing_path: clean,
            });
        }
    }
}

#[cfg(windows)]
fn scan_appcompat_layers(out: &mut Vec<RegIssue>) {
    let targets = [
        (RegHive::Hkcu, "Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Layers"),
        (RegHive::Hklm64, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Layers"),
        (RegHive::Hkcu, "Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Compatibility Assistant\\Store"),
    ];
    for (hive, sub) in targets {
        for (name, _) in enum_reg_all_value_names(hive, sub) {
            if is_confirmed_missing_on_fixed_drive(&name) {
                out.push(RegIssue {
                    rule: SafeRegRule::AppCompatLayers,
                    hive,
                    subkey_path: sub.into(),
                    target: RegDeleteTarget::ValueName(name.clone()),
                    referenced_missing_path: name,
                });
            }
        }
    }
}

#[cfg(windows)]
fn scan_orphan_firewall_rules(out: &mut Vec<RegIssue>) {
    let sub = "SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules";
    for (name, val) in enum_reg_string_values(RegHive::Hklm64, sub) {
        // Only check explicit `|App=C:\...|` entries; skip rules without App= or pointing to System32
        if let Some(app_part) = val.split('|').find(|p| p.starts_with("App=") || p.starts_with("app=")) {
            let raw_path = &app_part[4..];
            let expanded = expand_env(raw_path);
            let lower = expanded.to_ascii_lowercase();
            if lower.starts_with("c:\\windows\\") || lower.contains("\\windowsapps\\") {
                continue;
            }
            if is_confirmed_missing_on_fixed_drive(&expanded) {
                out.push(RegIssue {
                    rule: SafeRegRule::OrphanFirewallRules,
                    hive: RegHive::Hklm64,
                    subkey_path: sub.into(),
                    target: RegDeleteTarget::ValueName(name),
                    referenced_missing_path: expanded,
                });
            }
        }
    }
}

#[cfg(windows)]
fn scan_orphan_app_paths(hive: RegHive, base: &str, out: &mut Vec<RegIssue>) {
    for subname in enum_reg_subkeys(hive, base) {
        let full = format!("{}\\{}", base, subname);
        if let Some(default_val) = read_reg_sz(hive, &full, "") {
            let expanded = expand_env(&default_val);
            let cleaned = extract_exe_path_simple(&expanded)
                .unwrap_or_else(|| strip_quotes(&expanded));
            if cleaned.to_ascii_lowercase().starts_with("c:\\windows\\") {
                continue;
            }
            if is_confirmed_missing_on_fixed_drive(&cleaned) {
                out.push(RegIssue {
                    rule: SafeRegRule::OrphanAppPaths,
                    hive,
                    subkey_path: full,
                    target: RegDeleteTarget::EntireSubkey,
                    referenced_missing_path: cleaned,
                });
            }
        }
    }
}

#[cfg(windows)]
fn scan_orphan_uninstall(hive: RegHive, base: &str, out: &mut Vec<RegIssue>) {
    for subname in enum_reg_subkeys(hive, base) {
        // Never touch MSI GUID entries (`{...}`) or Windows system components!
        if subname.starts_with('{') && subname.ends_with('}') {
            continue;
        }
        let full = format!("{}\\{}", base, subname);
        if read_reg_dword(hive, &full, "SystemComponent").unwrap_or(0) == 1 {
            continue;
        }
        if read_reg_dword(hive, &full, "WindowsInstaller").unwrap_or(0) == 1 {
            continue;
        }
        let Some(uninst) = read_reg_sz(hive, &full, "UninstallString") else {
            continue;
        };
        let lower_u = uninst.to_ascii_lowercase();
        if lower_u.contains("msiexec") || lower_u.contains("rundll32") {
            continue;
        }
        let Some(exe) = extract_exe_path_simple(&expand_env(&uninst)) else {
            continue;
        };
        if exe.to_ascii_lowercase().starts_with("c:\\windows\\") {
            continue;
        }
        if is_confirmed_missing_on_fixed_drive(&exe) {
            out.push(RegIssue {
                rule: SafeRegRule::OrphanUninstallEntry,
                hive,
                subkey_path: full,
                target: RegDeleteTarget::EntireSubkey,
                referenced_missing_path: exe,
            });
        }
    }
}

// ===== SAFE PATH VALIDATION =====

#[cfg(windows)]
fn is_confirmed_missing_on_fixed_drive(raw_path: &str) -> bool {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{
        GetLastError, ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND,
    };
    use windows::Win32::Storage::FileSystem::{
        GetDriveTypeW, GetFileAttributesW, INVALID_FILE_ATTRIBUTES,
    };

    let p = strip_quotes(raw_path);
    let bytes = p.as_bytes();
    if bytes.len() < 4 || bytes[1] != b':' || (bytes[2] != b'\\' && bytes[2] != b'/') {
        return false;
    }
    // Must end with a known executable/binary extension to prevent false positives on arbitrary strings
    let lower = p.to_ascii_lowercase();
    if !lower.ends_with(".exe") && !lower.ends_with(".dll") && !lower.ends_with(".cpl") {
        return false;
    }
    let root: Vec<u16> = format!("{}:\\\0", bytes[0] as char).encode_utf16().collect();
    if unsafe { GetDriveTypeW(PCWSTR(root.as_ptr())) } != 3 {
        return false; // Only DRIVE_FIXED online volumes!
    }
    let wide: Vec<u16> = p.encode_utf16().chain(Some(0)).collect();
    let attrs = unsafe { GetFileAttributesW(PCWSTR(wide.as_ptr())) };
    if attrs == INVALID_FILE_ATTRIBUTES {
        let err = unsafe { GetLastError() };
        err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND
    } else {
        false
    }
}

fn strip_quotes(s: &str) -> String {
    s.trim().trim_matches('"').trim().to_string()
}

fn extract_exe_path_simple(s: &str) -> Option<String> {
    let t = s.trim();
    if let Some(rest) = t.strip_prefix('"') {
        if let Some(end) = rest.find('"') {
            return Some(rest[..end].to_string());
        }
    }
    let lower = t.to_ascii_lowercase();
    if let Some(pos) = lower.find(".exe") {
        return Some(t[..pos + 4].trim().to_string());
    }
    None
}

#[cfg(windows)]
fn expand_env(input: &str) -> String {
    use windows::core::PCWSTR;
    use windows::Win32::System::Environment::ExpandEnvironmentStringsW;

    if !input.contains('%') {
        return input.to_string();
    }
    let wide: Vec<u16> = input.encode_utf16().chain(Some(0)).collect();
    let mut buf = vec![0u16; 2048];
    let n = unsafe { ExpandEnvironmentStringsW(PCWSTR(wide.as_ptr()), Some(&mut buf)) };
    if n > 0 && (n as usize) <= buf.len() {
        String::from_utf16_lossy(&buf[..(n as usize).saturating_sub(1)])
    } else {
        input.to_string()
    }
}

// ===== TRANSACTIONAL UTF-16LE .REG BACKUP WRITER =====

#[cfg(windows)]
pub fn write_reg_backup_utf16le(issues: &[RegIssue], backup_dir: &Path) -> Result<PathBuf, String> {
    std::fs::create_dir_all(backup_dir).map_err(|e| e.to_string())?;
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let path = backup_dir.join(format!("reg_backup_{}.reg", ts));

    let mut text = String::from("Windows Registry Editor Version 5.00\r\n\r\n");
    for issue in issues {
        match &issue.target {
            RegDeleteTarget::ValueName(val_name) => {
                if let Some((reg_type, raw)) = read_reg_raw_value(issue.hive, &issue.subkey_path, val_name) {
                    text.push_str(&format!("[{}\\{}]\r\n", issue.hive.header_prefix(), issue.subkey_path));
                    text.push_str(&format_reg_value_line(val_name, reg_type, &raw));
                    text.push_str("\r\n");
                }
            }
            RegDeleteTarget::EntireSubkey => {
                export_subkey_recursive(issue.hive, &issue.subkey_path, &mut text, 0);
            }
        }
    }

    // Encode UTF-16LE with BOM (0xFF, 0xFE)
    let mut bytes = Vec::with_capacity(2 + text.len() * 2);
    bytes.push(0xFF);
    bytes.push(0xFE);
    for u in text.encode_utf16() {
        bytes.extend_from_slice(&u.to_le_bytes());
    }
    if bytes.len() < 80 {
        return Err("Backup vacío: no se pudieron leer valores para respaldar.".into());
    }

    let mut file = std::fs::File::create(&path).map_err(|e| e.to_string())?;
    file.write_all(&bytes).map_err(|e| e.to_string())?;
    file.sync_all().map_err(|e| e.to_string())?;
    Ok(path)
}

#[cfg(windows)]
fn export_subkey_recursive(hive: RegHive, subkey: &str, out: &mut String, depth: usize) {
    if depth > 8 {
        return;
    }
    out.push_str(&format!("[{}\\{}]\r\n", hive.header_prefix(), subkey));
    for (name, _) in enum_reg_all_value_names(hive, subkey) {
        if let Some((reg_type, raw)) = read_reg_raw_value(hive, subkey, &name) {
            out.push_str(&format_reg_value_line(&name, reg_type, &raw));
        }
    }
    out.push_str("\r\n");
    for child in enum_reg_subkeys(hive, subkey) {
        let child_path = format!("{}\\{}", subkey, child);
        export_subkey_recursive(hive, &child_path, out, depth + 1);
    }
}

fn escape_reg_str(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn format_hex_bytes(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect::<Vec<_>>()
        .join(",")
}

fn format_reg_value_line(name: &str, reg_type: u32, raw: &[u8]) -> String {
    let key_part = if name.is_empty() {
        "@".to_string()
    } else {
        format!("\"{}\"", escape_reg_str(name))
    };
    match reg_type {
        1 => {
            // REG_SZ — if string contains control chars (\r, \n, \t), export as hex(1) so reg.exe import NEVER fails!
            let u16s: Vec<u16> = raw
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .take_while(|&c| c != 0)
                .collect();
            let s = String::from_utf16_lossy(&u16s);
            if s.chars().any(|c| (c as u32) < 0x20) {
                format!("{}=hex(1):{}\r\n", key_part, format_hex_bytes(raw))
            } else {
                format!("{}=\"{}\"\r\n", key_part, escape_reg_str(&s))
            }
        }
        4 if raw.len() >= 4 => {
            // REG_DWORD
            let v = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
            format!("{}=dword:{:08x}\r\n", key_part, v)
        }
        3 => format!("{}=hex:{}\r\n", key_part, format_hex_bytes(raw)),
        t => format!("{}=hex({:x}):{}\r\n", key_part, t, format_hex_bytes(raw)),
    }
}

// ===== LOW-LEVEL WIN32 REGISTRY HELPERS =====

#[cfg(windows)]
fn hive_hkey(hive: RegHive) -> windows::Win32::System::Registry::HKEY {
    use windows::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
    match hive {
        RegHive::Hkcu => HKEY_CURRENT_USER,
        RegHive::Hklm64 | RegHive::Hklm32 => HKEY_LOCAL_MACHINE,
    }
}

#[cfg(windows)]
fn delete_single_issue(issue: &RegIssue) -> bool {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegDeleteTreeW, RegDeleteValueW, RegOpenKeyExW, HKEY, KEY_SET_VALUE,
        KEY_WOW64_64KEY, KEY_WRITE,
    };

    let root = hive_hkey(issue.hive);
    let sub_w: Vec<u16> = issue.subkey_path.encode_utf16().chain(Some(0)).collect();
    unsafe {
        match &issue.target {
            RegDeleteTarget::ValueName(val_name) => {
                let mut hkey = HKEY::default();
                if RegOpenKeyExW(
                    root,
                    PCWSTR(sub_w.as_ptr()),
                    0,
                    KEY_SET_VALUE | KEY_WOW64_64KEY,
                    &mut hkey,
                )
                .is_err()
                {
                    return false;
                }
                let val_w: Vec<u16> = val_name.encode_utf16().chain(Some(0)).collect();
                let ok = RegDeleteValueW(hkey, PCWSTR(val_w.as_ptr())).is_ok();
                let _ = RegCloseKey(hkey);
                ok
            }
            RegDeleteTarget::EntireSubkey => {
                let Some(pos) = issue.subkey_path.rfind('\\') else {
                    return false;
                };
                let parent_w: Vec<u16> = issue.subkey_path[..pos]
                    .encode_utf16()
                    .chain(Some(0))
                    .collect();
                let child_w: Vec<u16> = issue.subkey_path[pos + 1..]
                    .encode_utf16()
                    .chain(Some(0))
                    .collect();
                let mut hkey = HKEY::default();
                if RegOpenKeyExW(
                    root,
                    PCWSTR(parent_w.as_ptr()),
                    0,
                    KEY_WRITE | KEY_WOW64_64KEY,
                    &mut hkey,
                )
                .is_err()
                {
                    return false;
                }
                let ok = RegDeleteTreeW(hkey, PCWSTR(child_w.as_ptr())).is_ok();
                let _ = RegCloseKey(hkey);
                ok
            }
        }
    }
}

#[cfg(windows)]
fn enum_reg_subkeys(hive: RegHive, subkey: &str) -> Vec<String> {
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::System::Registry::{
        RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, HKEY, KEY_ENUMERATE_SUB_KEYS, KEY_WOW64_64KEY,
    };

    let mut out = Vec::new();
    let sub_w: Vec<u16> = subkey.encode_utf16().chain(Some(0)).collect();
    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(
            hive_hkey(hive),
            PCWSTR(sub_w.as_ptr()),
            0,
            KEY_ENUMERATE_SUB_KEYS | KEY_WOW64_64KEY,
            &mut hkey,
        )
        .is_err()
        {
            return out;
        }
        let mut idx = 0u32;
        loop {
            let mut buf = [0u16; 512];
            let mut len = buf.len() as u32;
            if RegEnumKeyExW(
                hkey,
                idx,
                PWSTR(buf.as_mut_ptr()),
                &mut len,
                None,
                PWSTR::null(),
                None,
                None,
            )
            .is_err()
            {
                break;
            }
            idx += 1;
            out.push(String::from_utf16_lossy(&buf[..len as usize]));
        }
        let _ = RegCloseKey(hkey);
    }
    out
}

#[cfg(windows)]
fn enum_reg_string_values(hive: RegHive, subkey: &str) -> Vec<(String, String)> {
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::ERROR_NO_MORE_ITEMS;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegEnumValueW, RegOpenKeyExW, RegQueryInfoKeyW, HKEY, KEY_QUERY_VALUE,
        KEY_WOW64_64KEY, REG_EXPAND_SZ, REG_SZ,
    };

    let mut out = Vec::new();
    let sub_w: Vec<u16> = subkey.encode_utf16().chain(Some(0)).collect();
    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(
            hive_hkey(hive),
            PCWSTR(sub_w.as_ptr()),
            0,
            KEY_QUERY_VALUE | KEY_WOW64_64KEY,
            &mut hkey,
        )
        .is_err()
        {
            return out;
        }
        let mut max_name_len = 512u32;
        let mut max_val_bytes = 8192u32;
        let _ = RegQueryInfoKeyW(
            hkey,
            PWSTR::null(),
            None,
            None,
            None,
            None,
            None,
            None,
            Some(&mut max_name_len),
            Some(&mut max_val_bytes),
            None,
            None,
        );
        let name_cap = (max_name_len as usize + 16).clamp(512, 32768);
        let data_cap = (max_val_bytes as usize + 64).clamp(4096, 262144);
        let mut name_buf = vec![0u16; name_cap];
        let mut data_buf = vec![0u8; data_cap];

        let mut idx = 0u32;
        loop {
            let mut name_len = name_buf.len() as u32;
            let mut vtype = 0u32;
            let mut data_len = data_buf.len() as u32;
            let err = RegEnumValueW(
                hkey,
                idx,
                PWSTR(name_buf.as_mut_ptr()),
                &mut name_len,
                None,
                Some(&mut vtype),
                Some(data_buf.as_mut_ptr()),
                Some(&mut data_len),
            );
            if err == ERROR_NO_MORE_ITEMS {
                break;
            }
            idx += 1;
            if err.is_err() {
                // Skip oversized or unreadable value instead of aborting the whole key!
                continue;
            }
            if vtype == REG_SZ.0 || vtype == REG_EXPAND_SZ.0 {
                let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
                let u16s: Vec<u16> = data_buf[..data_len as usize]
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .take_while(|&c| c != 0)
                    .collect();
                out.push((name, String::from_utf16_lossy(&u16s)));
            }
        }
        let _ = RegCloseKey(hkey);
    }
    out
}

#[cfg(windows)]
fn enum_reg_all_value_names(hive: RegHive, subkey: &str) -> Vec<(String, u32)> {
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::System::Registry::{
        RegCloseKey, RegEnumValueW, RegOpenKeyExW, HKEY, KEY_QUERY_VALUE, KEY_WOW64_64KEY,
    };

    let mut out = Vec::new();
    let sub_w: Vec<u16> = subkey.encode_utf16().chain(Some(0)).collect();
    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(
            hive_hkey(hive),
            PCWSTR(sub_w.as_ptr()),
            0,
            KEY_QUERY_VALUE | KEY_WOW64_64KEY,
            &mut hkey,
        )
        .is_err()
        {
            return out;
        }
        let mut idx = 0u32;
        loop {
            let mut name_buf = [0u16; 512];
            let mut name_len = name_buf.len() as u32;
            let mut vtype = 0u32;
            if RegEnumValueW(
                hkey,
                idx,
                PWSTR(name_buf.as_mut_ptr()),
                &mut name_len,
                None,
                Some(&mut vtype),
                None,
                None,
            )
            .is_err()
            {
                break;
            }
            idx += 1;
            out.push((String::from_utf16_lossy(&name_buf[..name_len as usize]), vtype));
        }
        let _ = RegCloseKey(hkey);
    }
    out
}

#[cfg(windows)]
fn read_reg_raw_value(hive: RegHive, subkey: &str, name: &str) -> Option<(u32, Vec<u8>)> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, KEY_QUERY_VALUE, KEY_WOW64_64KEY,
        REG_VALUE_TYPE,
    };

    let sub_w: Vec<u16> = subkey.encode_utf16().chain(Some(0)).collect();
    let val_w: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(
            hive_hkey(hive),
            PCWSTR(sub_w.as_ptr()),
            0,
            KEY_QUERY_VALUE | KEY_WOW64_64KEY,
            &mut hkey,
        )
        .is_err()
        {
            return None;
        }
        let mut vtype = REG_VALUE_TYPE::default();
        let mut size = 0u32;
        let ok = RegQueryValueExW(
            hkey,
            PCWSTR(val_w.as_ptr()),
            None,
            Some(&mut vtype),
            None,
            Some(&mut size),
        )
        .is_ok();
        if !ok {
            let _ = RegCloseKey(hkey);
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        let ok2 = RegQueryValueExW(
            hkey,
            PCWSTR(val_w.as_ptr()),
            None,
            Some(&mut vtype),
            Some(buf.as_mut_ptr()),
            Some(&mut size),
        )
        .is_ok();
        let _ = RegCloseKey(hkey);
        if ok2 {
            Some((vtype.0, buf))
        } else {
            None
        }
    }
}

#[cfg(windows)]
fn read_reg_sz(hive: RegHive, subkey: &str, name: &str) -> Option<String> {
    let (vtype, raw) = read_reg_raw_value(hive, subkey, name)?;
    if vtype == 1 || vtype == 2 {
        let u16s: Vec<u16> = raw
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|&c| c != 0)
            .collect();
        Some(String::from_utf16_lossy(&u16s))
    } else {
        None
    }
}

#[cfg(windows)]
fn read_reg_dword(hive: RegHive, subkey: &str, name: &str) -> Option<u32> {
    let (vtype, raw) = read_reg_raw_value(hive, subkey, name)?;
    if vtype == 4 && raw.len() >= 4 {
        Some(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(windows)]
    fn transactional_reg_backup_and_undo_roundtrip() {
        use windows::core::PCWSTR;
        use windows::Win32::System::Registry::{
            RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegSetValueExW, HKEY, HKEY_CURRENT_USER,
            KEY_WRITE, REG_OPTION_NON_VOLATILE, REG_SZ,
        };

        let test_sub = "Software\\TaiSoluciones\\__TestUndo";
        let sub_w: Vec<u16> = test_sub.encode_utf16().chain(Some(0)).collect();
        let val_w: Vec<u16> = "DummyVal\0".encode_utf16().collect();
        let data_w: Vec<u16> = "HelloTai\0".encode_utf16().collect();
        let data_bytes: Vec<u8> = data_w.iter().flat_map(|u| u.to_le_bytes()).collect();

        unsafe {
            let mut hkey = HKEY::default();
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(sub_w.as_ptr()),
                0,
                PCWSTR::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                None,
                &mut hkey,
                None,
            )
            .ok()
            .unwrap();
            RegSetValueExW(hkey, PCWSTR(val_w.as_ptr()), 0, REG_SZ, Some(&data_bytes))
                .ok()
                .unwrap();
            let _ = RegCloseKey(hkey);
        }

        let issue = RegIssue {
            rule: SafeRegRule::MuiCache,
            hive: RegHive::Hkcu,
            subkey_path: test_sub.into(),
            target: RegDeleteTarget::ValueName("DummyVal".into()),
            referenced_missing_path: "C:\\NonExistent\\foo.exe".into(),
        };

        let tmp_dir = std::env::temp_dir().join("tai_clean_test_backups");
        let rep = clean_registry_issues(&[issue], &tmp_dir);
        assert_eq!(rep.removed_count, 1);
        assert!(read_reg_sz(RegHive::Hkcu, test_sub, "DummyVal").is_none());

        // Now test 1-click Undo restore!
        restore_registry_backup(Path::new(&rep.backup_path)).unwrap();
        assert_eq!(
            read_reg_sz(RegHive::Hkcu, test_sub, "DummyVal").as_deref(),
            Some("HelloTai")
        );

        // Cleanup test key & backup
        let _ = std::fs::remove_dir_all(&tmp_dir);
        unsafe {
            let parent_w: Vec<u16> = "Software\\TaiSoluciones\0".encode_utf16().collect();
            let child_w: Vec<u16> = "__TestUndo\0".encode_utf16().collect();
            let mut hkey = HKEY::default();
            if windows::Win32::System::Registry::RegOpenKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(parent_w.as_ptr()),
                0,
                KEY_WRITE,
                &mut hkey,
            )
            .is_ok()
            {
                let _ = RegDeleteTreeW(hkey, PCWSTR(child_w.as_ptr()));
                let _ = RegCloseKey(hkey);
            }
        }
    }
}
