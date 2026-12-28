pub mod custom_rules;
pub mod junk;
pub mod preview;
pub mod registry;
pub mod report;
pub mod shortcuts;

pub use custom_rules::{is_exclusion_matched, is_safe_custom_include};
pub use junk::{
    clean_junk_targets, clean_junk_targets_with_progress, scan_junk_targets,
    scan_junk_targets_with_progress, CleanProgressEvent, JunkCleanReport, JunkGroup,
    JunkTargetResult,
};
pub use preview::{build_preview_for_target, PreviewFileItem};
pub use registry::{
    clean_registry_issues, delete_registry_backup, list_registry_backups, restore_registry_backup,
    scan_registry_issues, scan_registry_issues_filtered, RegBackupInfo, RegCleanReport, RegHive,
    RegIssue, SafeRegRule,
};
pub use report::{CleanCategoryReport, DetailedCleanReport};
pub use shortcuts::{scan_broken_shortcuts, BrokenShortcut};
