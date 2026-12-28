pub mod cleaner;
pub mod config;
pub mod cpu_sets;
pub mod guardian;
pub mod launcher;
pub mod locksmith;
pub mod notable;
pub mod process;
pub mod services;
pub mod uac;
pub mod vram;
pub mod whitelist;

pub use cleaner::{
    capture_memory_snapshot, purge_single_memory_list, query_commit_charge, CleanReport,
    CommitChargeInfo, GranularPurgeResult, MemoryListKind, MemorySnapshot, Profile, SavedApp,
};
pub use config::{AppConfig, CustomCleanInclude, LauncherConfig, LauncherPreset, UiMode};
pub use cpu_sets::{
    apply_cpu_policy_to_handle, apply_cpu_policy_to_pid, inspect_cpu_sets, CpuPolicy,
    CpuSetTopology,
};
pub use guardian::GuardianController;
pub use locksmith::{find_locking_processes, terminate_locking_pid, LockingAppType, LockingProcess};
pub use notable::{detect_running_notable, NotableCategory, NotableItem};
pub use process::{AppGroup, ProcessInfo, ProtectionReason, ReclaimEstimate};

/// Format bytes into a human-readable string (MB / GB).
pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.0} MB", b / MB)
    } else if b >= KB {
        format!("{:.0} KB", b / KB)
    } else {
        format!("{} B", bytes)
    }
}
