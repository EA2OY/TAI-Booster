use crate::cleaner::{Profile, SavedApp};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UiMode {
    Simple,
    Technical,
}

impl Default for UiMode {
    fn default() -> Self {
        Self::Simple
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomCleanInclude {
    pub path: String,
    /// Semicolon-separated glob extensions, e.g. "*.tmp;*.log" or "*" for all files.
    #[serde(default)]
    pub pattern: String,
    #[serde(default)]
    pub recursive: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LauncherPreset {
    pub name: String,
    pub exe_path: String,
    #[serde(default)]
    pub args: String,
    #[serde(default)]
    pub cpu_policy: u8, // 0=Auto, 1=P-Cores, 2=CCD0/X3D, 3=E-Cores
    #[serde(default = "default_true")]
    pub boost_power_plan: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LauncherConfig {
    pub target_exe_path: String,
    #[serde(default)]
    pub target_args: String,
    pub boost_power_plan: bool,
    pub pause_services: bool,
    pub restore_on_exit: bool,
    #[serde(default)]
    pub cpu_policy: u8,
}

impl Default for LauncherConfig {
    fn default() -> Self {
        Self {
            target_exe_path: String::new(),
            target_args: String::new(),
            boost_power_plan: true,
            pause_services: true,
            restore_on_exit: true,
            cpu_policy: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    pub ui_mode: UiMode,
    pub active_profile: Profile,
    /// User-defined executable names to keep open (lowercased, e.g. "discord.exe").
    pub user_whitelist: Vec<String>,
    /// Try graceful WM_CLOSE before TerminateProcess.
    pub graceful_close_first: bool,
    /// Trim Working Sets of surviving processes.
    pub trim_working_sets: bool,
    /// Purge OS Standby List (requires Administrator).
    pub purge_standby_list: bool,
    /// Pause non-essential background/updater services during cleaning (requires Admin).
    #[serde(default)]
    pub pause_background_services: bool,
    /// Restart explorer.exe on aggressive cleans to flush Windows Shell RAM & VRAM leaks (~500MB+).
    /// Off by default so file copies/open Explorer folders are never aborted unexpectedly.
    #[serde(default)]
    pub restart_explorer: bool,
    /// Apps closed in the last cleaning session, available for one-click restore.
    pub last_session_apps: Vec<SavedApp>,
    /// Services paused in the last session so they can be resumed on restore.
    #[serde(default)]
    pub paused_services: Vec<String>,
    /// Notable suite IDs the user explicitly chose to close when clicking "Recordar preferencias"
    /// so Max Release won't ask about them again on future launches.
    #[serde(default)]
    pub max_release_auto_close_ids: Vec<String>,
    /// Path to the latest transactional `.reg` backup created by tai-clean (for 1-click Undo).
    #[serde(default)]
    pub last_reg_backup_path: String,
    /// User-defined file/folder paths NEVER touched by tai-clean.
    #[serde(default)]
    pub clean_exclusions: Vec<String>,
    /// User-defined extra folders to clean in tai-clean.
    #[serde(default)]
    pub clean_custom_includes: Vec<CustomCleanInclude>,
    /// Quick-launch recent/favorite presets for Auto-Boost Launcher (up to 8).
    #[serde(default)]
    pub launcher_presets: Vec<LauncherPreset>,
    /// Auto-Boost Launcher settings.
    #[serde(default)]
    pub launcher: LauncherConfig,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            ui_mode: UiMode::Simple,
            active_profile: Profile::AiLocal,
            user_whitelist: Vec::new(),
            graceful_close_first: true,
            trim_working_sets: true,
            purge_standby_list: true,
            pause_background_services: true,
            restart_explorer: false,
            last_session_apps: Vec::new(),
            paused_services: Vec::new(),
            max_release_auto_close_ids: Vec::new(),
            last_reg_backup_path: String::new(),
            clean_exclusions: Vec::new(),
            clean_custom_includes: Vec::new(),
            launcher_presets: Vec::new(),
            launcher: LauncherConfig::default(),
        }
    }
}

impl AppConfig {
    /// Portable config path: tries next to the executable first, falls back to %APPDATA%.
    pub fn config_path() -> PathBuf {
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                let candidate = dir.join("config.toml");
                if candidate.exists() || is_dir_writable(dir) {
                    return candidate;
                }
            }
        }
        if let Ok(appdata) = std::env::var("APPDATA") {
            let dir = PathBuf::from(appdata).join("TaiSoluciones").join("TAI-Booster");
            let _ = std::fs::create_dir_all(&dir);
            return dir.join("config.toml");
        }
        PathBuf::from("config.toml")
    }

    pub fn load() -> Self {
        let path = Self::config_path();
        if let Ok(text) = std::fs::read_to_string(&path) {
            if let Ok(cfg) = toml::from_str::<AppConfig>(&text) {
                return cfg;
            }
        }
        Self::default()
    }

    pub fn save(&self) -> Result<(), String> {
        let path = Self::config_path();
        let text = toml::to_string_pretty(self).map_err(|e| e.to_string())?;
        std::fs::write(&path, text).map_err(|e| e.to_string())
    }

    pub fn is_whitelisted(&self, exe_name: &str) -> bool {
        let lower = exe_name.to_ascii_lowercase();
        self.user_whitelist.iter().any(|w| w.eq_ignore_ascii_case(&lower))
    }

    pub fn set_whitelisted(&mut self, exe_name: &str, whitelisted: bool) {
        let lower = exe_name.to_ascii_lowercase();
        self.user_whitelist.retain(|w| !w.eq_ignore_ascii_case(&lower));
        if whitelisted {
            self.user_whitelist.push(lower);
            self.user_whitelist.sort();
        }
    }
}

fn is_dir_writable(dir: &std::path::Path) -> bool {
    let probe = dir.join(".tai_write_probe");
    if std::fs::write(&probe, b"").is_ok() {
        let _ = std::fs::remove_file(&probe);
        true
    } else {
        false
    }
}
