//! `tai-diskmap` — Mapa de Disco SpaceMonger Pro + Analítica Profunda + Duplicados + ADS + Shredder.

pub mod actions;
pub mod ads;
pub mod analytics;
pub mod duplicates;
pub mod empty_cleaner;
pub mod hash_pure;
pub mod scanner;
pub mod shredder;
pub mod treemap;

pub use actions::{
    is_executable_file, is_protected_system_path, move_to_recycle_bin, open_in_explorer,
    open_item_unelevated, open_properties_dialog, should_skip_system_dir_traversal,
};
pub use ads::{delete_ads_stream, scan_ads_streams, AdsStreamEntry};
pub use analytics::{
    analyze_tree_categories, top_giant_files, CategoryBreakdown, GiantFileItem,
};
pub use duplicates::{
    find_duplicates, DuplicateGroup, DuplicateScanOptions, DuplicateScanProgress,
    DuplicateScanReport,
};
pub use empty_cleaner::{scan_empty_items, EmptyItem, EmptyScanReport};
pub use hash_pure::blake2b_256;
pub use scanner::{
    format_bytes, is_cloud_reparse_tag, is_mount_or_symlink_tag, list_available_drives,
    scan_directory, DiskTree, DriveVolumeInfo, ExtCategory, FsNode, ScanOptions, ScanProgress,
    FLAG_CLOUD_PLACEHOLDER, FLAG_DELETED, FLAG_IS_DIR, FLAG_SKIPPED_MOUNT, FLAG_SYSTEM_OVERHEAD,
};
pub use shredder::{is_path_on_ssd, shred_file_1pass};
pub use treemap::{
    hit_test, render_treemap, TreemapHitRect, TreemapPalette, TreemapRenderOptions,
    TreemapRenderResult, NODE_IDX_FREE_SPACE,
};
