//! Escáner ultrarrápido de disco en Windows con:
//! 1. Arena compacta (`FsNode` + `names_arena: String`) para bajo consumo de RAM.
//! 2. Detección nativa de puntos de montaje NTFS (`IO_REPARSE_TAG_MOUNT_POINT`) y symlinks.
//! 3. Detección nativa de placeholders Cloud (`IO_REPARSE_TAG_CLOUD*`, `OFFLINE`, `RECALL_ON_DATA_ACCESS`)
//!    y lectura del tamaño físico real con `GetCompressedFileSizeW` SIN hidratar archivos en la nube.

use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use rayon::prelude::*;
use serde::{Deserialize, Serialize};

pub const FLAG_IS_DIR: u16 = 1 << 0;
pub const FLAG_CLOUD_PLACEHOLDER: u16 = 1 << 1;
pub const FLAG_SKIPPED_MOUNT: u16 = 1 << 2;
pub const FLAG_SYSTEM_OVERHEAD: u16 = 1 << 3;
pub const FLAG_DELETED: u16 = 1 << 4;

pub const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
pub const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;

/// Matches OneDrive / Cloud Files API reparse tags (`IO_REPARSE_TAG_CLOUD` `0x9000001A` .. `CLOUD_F`).
#[inline]
pub fn is_cloud_reparse_tag(tag: u32) -> bool {
    (tag & 0xFFFF_0FFF) == 0x9000_001A
}

/// Matches NTFS folder volume mount points / junctions and symbolic links.
#[inline]
pub fn is_mount_or_symlink_tag(tag: u32) -> bool {
    tag == IO_REPARSE_TAG_MOUNT_POINT || tag == IO_REPARSE_TAG_SYMLINK
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum ExtCategory {
    Other = 0,
    AiModel = 1,
    Video = 2,
    Audio = 3,
    Image = 4,
    Archive = 5,
    Executable = 6,
    GameData = 7,
    DocumentCode = 8,
    System = 9,
}

impl ExtCategory {
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::AiModel,
            2 => Self::Video,
            3 => Self::Audio,
            4 => Self::Image,
            5 => Self::Archive,
            6 => Self::Executable,
            7 => Self::GameData,
            8 => Self::DocumentCode,
            9 => Self::System,
            _ => Self::Other,
        }
    }

    pub fn from_filename(name: &str) -> Self {
        let Some(dot) = name.rfind('.') else {
            return Self::Other;
        };
        let ext = &name[dot + 1..];
        if ext.eq_ignore_ascii_case("gguf")
            || ext.eq_ignore_ascii_case("safetensors")
            || ext.eq_ignore_ascii_case("ckpt")
            || ext.eq_ignore_ascii_case("onnx")
            || ext.eq_ignore_ascii_case("pt")
            || ext.eq_ignore_ascii_case("pth")
            || ext.eq_ignore_ascii_case("bin")
        {
            Self::AiModel
        } else if ext.eq_ignore_ascii_case("mp4")
            || ext.eq_ignore_ascii_case("mkv")
            || ext.eq_ignore_ascii_case("mov")
            || ext.eq_ignore_ascii_case("avi")
            || ext.eq_ignore_ascii_case("webm")
            || ext.eq_ignore_ascii_case("ts")
        {
            Self::Video
        } else if ext.eq_ignore_ascii_case("mp3")
            || ext.eq_ignore_ascii_case("flac")
            || ext.eq_ignore_ascii_case("wav")
            || ext.eq_ignore_ascii_case("ogg")
            || ext.eq_ignore_ascii_case("m4a")
        {
            Self::Audio
        } else if ext.eq_ignore_ascii_case("png")
            || ext.eq_ignore_ascii_case("jpg")
            || ext.eq_ignore_ascii_case("jpeg")
            || ext.eq_ignore_ascii_case("webp")
            || ext.eq_ignore_ascii_case("psd")
            || ext.eq_ignore_ascii_case("raw")
            || ext.eq_ignore_ascii_case("bmp")
        {
            Self::Image
        } else if ext.eq_ignore_ascii_case("zip")
            || ext.eq_ignore_ascii_case("7z")
            || ext.eq_ignore_ascii_case("rar")
            || ext.eq_ignore_ascii_case("iso")
            || ext.eq_ignore_ascii_case("tar")
            || ext.eq_ignore_ascii_case("gz")
            || ext.eq_ignore_ascii_case("xz")
            || ext.eq_ignore_ascii_case("zst")
            || ext.eq_ignore_ascii_case("cab")
        {
            Self::Archive
        } else if ext.eq_ignore_ascii_case("exe")
            || ext.eq_ignore_ascii_case("dll")
            || ext.eq_ignore_ascii_case("msi")
            || ext.eq_ignore_ascii_case("sys")
            || ext.eq_ignore_ascii_case("pdb")
        {
            Self::Executable
        } else if ext.eq_ignore_ascii_case("pak")
            || ext.eq_ignore_ascii_case("vpk")
            || ext.eq_ignore_ascii_case("ba2")
            || ext.eq_ignore_ascii_case("rpf")
            || ext.eq_ignore_ascii_case("ucas")
            || ext.eq_ignore_ascii_case("utoc")
            || ext.eq_ignore_ascii_case("wad")
            || ext.eq_ignore_ascii_case("assets")
        {
            Self::GameData
        } else if ext.eq_ignore_ascii_case("pdf")
            || ext.eq_ignore_ascii_case("docx")
            || ext.eq_ignore_ascii_case("xlsx")
            || ext.eq_ignore_ascii_case("md")
            || ext.eq_ignore_ascii_case("rs")
            || ext.eq_ignore_ascii_case("py")
            || ext.eq_ignore_ascii_case("js")
            || ext.eq_ignore_ascii_case("ts")
            || ext.eq_ignore_ascii_case("json")
            || ext.eq_ignore_ascii_case("txt")
            || ext.eq_ignore_ascii_case("log")
        {
            Self::DocumentCode
        } else if ext.eq_ignore_ascii_case("vhdx")
            || ext.eq_ignore_ascii_case("vhd")
            || ext.eq_ignore_ascii_case("vmdk")
            || ext.eq_ignore_ascii_case("wim")
            || ext.eq_ignore_ascii_case("esd")
            || ext.eq_ignore_ascii_case("dmp")
        {
            Self::System
        } else {
            Self::Other
        }
    }

    pub fn label_es(self) -> &'static str {
        match self {
            Self::AiModel => "Modelo IA",
            Self::Video => "Vídeo",
            Self::Audio => "Audio",
            Self::Image => "Imagen",
            Self::Archive => "Comprimido / ISO",
            Self::Executable => "Programa / DLL",
            Self::GameData => "Datos de Juego",
            Self::DocumentCode => "Documento / Código",
            Self::System => "Sistema / VM",
            Self::Other => "Otros",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriveVolumeInfo {
    pub root_path: String,
    pub label: String,
    pub filesystem: String,
    pub drive_type: String,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub used_bytes: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct ScanOptions {
    /// Skip NTFS mounted volumes (`IO_REPARSE_TAG_MOUNT_POINT`) and symbolic links.
    pub skip_mount_points: bool,
    /// Report real on-disk physical size via `GetCompressedFileSizeW` without hydrating cloud files.
    pub cloud_physical_only: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            skip_mount_points: true,
            cloud_physical_only: true,
        }
    }
}

#[derive(Debug, Default)]
pub struct ScanProgress {
    pub files_scanned: AtomicU64,
    pub dirs_scanned: AtomicU64,
    pub bytes_scanned: AtomicU64,
    pub cloud_placeholders: AtomicU64,
    pub skipped_mounts: AtomicU64,
}

#[derive(Debug, Clone, Copy)]
pub struct FsNode {
    pub name_off: u32,
    pub name_len: u16,
    pub flags: u16,
    pub parent: u32,
    pub first_child: u32,
    pub next_sibling: u32,
    pub physical_size: u64,
    pub logical_size: u64,
    pub file_count: u32,
    pub ext_cat: u8,
}

impl FsNode {
    #[inline]
    pub fn is_dir(&self) -> bool {
        (self.flags & FLAG_IS_DIR) != 0
    }
    #[inline]
    pub fn is_cloud_placeholder(&self) -> bool {
        (self.flags & FLAG_CLOUD_PLACEHOLDER) != 0
    }
    #[inline]
    pub fn is_skipped_mount(&self) -> bool {
        (self.flags & FLAG_SKIPPED_MOUNT) != 0
    }
    #[inline]
    pub fn is_system_overhead(&self) -> bool {
        (self.flags & FLAG_SYSTEM_OVERHEAD) != 0
    }
    #[inline]
    pub fn is_deleted(&self) -> bool {
        (self.flags & FLAG_DELETED) != 0
    }
}

#[derive(Debug, Clone)]
pub struct DiskTree {
    pub root_path: String,
    pub nodes: Vec<FsNode>,
    pub names_arena: String,
    pub total_volume_bytes: u64,
    pub free_volume_bytes: u64,
    pub used_volume_bytes: u64,
    pub skipped_mounts: Vec<String>,
    pub cloud_placeholder_count: u64,
    pub cloud_logical_saved_bytes: u64,
    pub scan_duration_ms: u64,
}

impl DiskTree {
    #[inline]
    pub fn node_name(&self, idx: u32) -> &str {
        let Some(n) = self.nodes.get(idx as usize) else {
            return "";
        };
        let start = n.name_off as usize;
        let end = start.saturating_add(n.name_len as usize);
        self.names_arena.get(start..end).unwrap_or("")
    }

    pub fn children_of(&self, idx: u32) -> Vec<u32> {
        let mut out = Vec::new();
        let Some(node) = self.nodes.get(idx as usize) else {
            return out;
        };
        let mut cur = node.first_child;
        while cur != u32::MAX {
            if let Some(child) = self.nodes.get(cur as usize) {
                if !child.is_deleted() {
                    out.push(cur);
                }
                cur = child.next_sibling;
            } else {
                break;
            }
        }
        out
    }

    pub fn ancestors(&self, mut idx: u32) -> Vec<(u32, String)> {
        let mut chain = Vec::new();
        while idx != u32::MAX {
            if let Some(n) = self.nodes.get(idx as usize) {
                chain.push((idx, self.node_name(idx).to_string()));
                idx = n.parent;
            } else {
                break;
            }
        }
        chain.reverse();
        chain
    }

    pub fn full_path(&self, idx: u32) -> String {
        if idx == 0 {
            return self.root_path.clone();
        }
        let chain = self.ancestors(idx);
        let mut p = self.root_path.trim_end_matches('\\').to_string();
        for (i, (_, name)) in chain.into_iter().enumerate() {
            if i == 0 {
                continue;
            }
            p.push('\\');
            p.push_str(&name);
        }
        p
    }

    /// Returns the direct child of `focus_dir` that contains `descendant` (or `descendant` itself).
    pub fn direct_child_containing(&self, focus_dir: u32, mut descendant: u32) -> Option<u32> {
        while descendant != u32::MAX && descendant != focus_dir {
            let n = self.nodes.get(descendant as usize)?;
            if n.parent == focus_dir {
                return Some(descendant);
            }
            descendant = n.parent;
        }
        None
    }

    /// Searches all non-deleted descendants of `root_idx` matching `query` (name/extension) and/or `cat_filter`,
    /// sorted descending by physical size.
    pub fn search_subtree(
        &self,
        root_idx: u32,
        query: &str,
        cat_filter: Option<ExtCategory>,
        max_results: usize,
    ) -> Vec<u32> {
        let q = query.trim().to_ascii_lowercase();
        let mut stack = Vec::with_capacity(256);
        let mut matches = Vec::new();
        if let Some(root) = self.nodes.get(root_idx as usize) {
            let mut cur = root.first_child;
            while cur != u32::MAX {
                stack.push(cur);
                cur = self.nodes.get(cur as usize).map(|n| n.next_sibling).unwrap_or(u32::MAX);
            }
        }
        while let Some(idx) = stack.pop() {
            let Some(n) = self.nodes.get(idx as usize) else {
                continue;
            };
            if n.is_deleted() {
                continue;
            }
            let name_match = q.is_empty() || self.node_name(idx).to_ascii_lowercase().contains(&q);
            let cat_match = match cat_filter {
                None => true,
                Some(cat) => !n.is_dir() && n.ext_cat == cat as u8,
            };
            if name_match && cat_match {
                matches.push(idx);
            }
            if n.is_dir() && !n.is_skipped_mount() {
                let mut cur = n.first_child;
                while cur != u32::MAX {
                    stack.push(cur);
                    cur = self.nodes.get(cur as usize).map(|c| c.next_sibling).unwrap_or(u32::MAX);
                }
            }
        }
        matches.sort_unstable_by(|&a, &b| {
            let na = &self.nodes[a as usize];
            let nb = &self.nodes[b as usize];
            nb.physical_size
                .cmp(&na.physical_size)
                .then_with(|| nb.logical_size.cmp(&na.logical_size))
        });
        matches.truncate(max_results);
        matches
    }

    /// Marks `idx` deleted in memory and subtracts its physical/logical size from all ancestors (O(depth)).
    pub fn mark_deleted(&mut self, idx: u32) {
        let Some(node) = self.nodes.get_mut(idx as usize) else {
            return;
        };
        if node.is_deleted() {
            return;
        }
        node.flags |= FLAG_DELETED;
        let phys = node.physical_size;
        let logi = node.logical_size;
        let cnt = if node.is_dir() {
            node.file_count
        } else {
            1
        };
        let mut parent = node.parent;
        while parent != u32::MAX {
            if let Some(p) = self.nodes.get_mut(parent as usize) {
                p.physical_size = p.physical_size.saturating_sub(phys);
                p.logical_size = p.logical_size.saturating_sub(logi);
                p.file_count = p.file_count.saturating_sub(cnt);
                parent = p.parent;
            } else {
                break;
            }
        }
    }
}

pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    const TB: f64 = GB * 1024.0;
    let b = bytes as f64;
    if b >= TB {
        format!("{:.2} TB", b / TB)
    } else if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.0} KB", b / KB)
    } else {
        format!("{} B", bytes)
    }
}

#[cfg(windows)]
pub fn list_available_drives() -> Vec<DriveVolumeInfo> {
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{
        GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDriveStringsW, GetVolumeInformationW,
    };

    let mut out = Vec::new();
    unsafe {
        let mut buf = [0u16; 512];
        let len = GetLogicalDriveStringsW(Some(&mut buf)) as usize;
        if len == 0 {
            return out;
        }
        for slice in buf[..len.min(buf.len())].split(|&c| c == 0) {
            if slice.is_empty() {
                continue;
            }
            let root = String::from_utf16_lossy(slice);
            let root_w: Vec<u16> = slice.iter().copied().chain(Some(0)).collect();
            let dtype = GetDriveTypeW(PCWSTR(root_w.as_ptr()));
            let drive_type = match dtype {
                3 => "Disco local",
                2 => "Extraíble / USB",
                4 => "Unidad de red",
                _ => continue,
            };

            let mut free_caller = 0u64;
            let mut total_bytes = 0u64;
            let mut total_free = 0u64;
            if GetDiskFreeSpaceExW(
                PCWSTR(root_w.as_ptr()),
                Some(&mut free_caller),
                Some(&mut total_bytes),
                Some(&mut total_free),
            )
            .is_err()
                || total_bytes == 0
            {
                continue;
            }

            let mut vol_name = [0u16; 128];
            let mut fs_name = [0u16; 64];
            let _ = GetVolumeInformationW(
                PCWSTR(root_w.as_ptr()),
                Some(&mut vol_name),
                None,
                None,
                None,
                Some(&mut fs_name),
            );
            let label = {
                let l = vol_name.iter().position(|&c| c == 0).unwrap_or(0);
                let s = String::from_utf16_lossy(&vol_name[..l]).trim().to_string();
                if s.is_empty() {
                    "Disco Local".into()
                } else {
                    s
                }
            };
            let filesystem = {
                let l = fs_name.iter().position(|&c| c == 0).unwrap_or(0);
                String::from_utf16_lossy(&fs_name[..l])
            };

            out.push(DriveVolumeInfo {
                root_path: root,
                label,
                filesystem,
                drive_type: drive_type.into(),
                total_bytes,
                free_bytes: total_free,
                used_bytes: total_bytes.saturating_sub(total_free),
            });
        }
    }
    out
}

#[cfg(not(windows))]
pub fn list_available_drives() -> Vec<DriveVolumeInfo> {
    Vec::new()
}

struct RawNode {
    name: Box<str>,
    flags: u16,
    ext_cat: u8,
    physical_size: u64,
    logical_size: u64,
    file_count: u32,
    children: Vec<RawNode>,
}

#[cfg(windows)]
fn to_extended_win32_path(path: &str) -> String {
    let trimmed = path.trim_end_matches('\\');
    if trimmed.starts_with(r"\\?\") {
        trimmed.to_string()
    } else if let Some(unc) = trimmed.strip_prefix(r"\\") {
        format!(r"\\?\UNC\{}", unc)
    } else {
        format!(r"\\?\{}", trimmed)
    }
}

#[cfg(windows)]
fn query_physical_size_no_hydrate(ext_full_path: &str, fallback_logical: u64) -> u64 {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::GetLastError;
    use windows::Win32::Storage::FileSystem::{GetCompressedFileSizeW, INVALID_FILE_SIZE};

    let wide: Vec<u16> = ext_full_path.encode_utf16().chain(Some(0)).collect();
    unsafe {
        let mut high = 0u32;
        let low = GetCompressedFileSizeW(PCWSTR(wide.as_ptr()), Some(&mut high));
        if low == INVALID_FILE_SIZE && GetLastError().0 != 0 {
            return fallback_logical;
        }
        ((high as u64) << 32) | (low as u64)
    }
}

#[cfg(windows)]
fn scan_dir_raw(
    ext_dir_path: String,
    display_name: String,
    opts: ScanOptions,
    cancel: &AtomicBool,
    progress: &Arc<ScanProgress>,
    skipped_mounts: &Arc<Mutex<Vec<String>>>,
    cloud_saved_bytes: &Arc<AtomicU64>,
    depth: u32,
) -> RawNode {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows::Win32::Storage::FileSystem::{
        FindClose, FindExInfoBasic, FindExSearchNameMatch, FindFirstFileExW, FindNextFileW,
        FILE_ATTRIBUTE_COMPRESSED, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_OFFLINE,
        FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS, FILE_ATTRIBUTE_RECALL_ON_OPEN,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_SPARSE_FILE, FIND_FIRST_EX_LARGE_FETCH,
        WIN32_FIND_DATAW,
    };

    if cancel.load(Ordering::Relaxed) {
        return RawNode {
            name: display_name.into_boxed_str(),
            flags: FLAG_IS_DIR,
            ext_cat: 0,
            physical_size: 0,
            logical_size: 0,
            file_count: 0,
            children: Vec::new(),
        };
    }

    progress.dirs_scanned.fetch_add(1, Ordering::Relaxed);

    let pattern = format!(r"{}\*", ext_dir_path);
    let pattern_w: Vec<u16> = pattern.encode_utf16().chain(Some(0)).collect();

    let mut files: Vec<RawNode> = Vec::new();
    let mut subdirs_to_scan: Vec<(String, String)> = Vec::new();
    let mut local_files = 0u64;
    let mut local_bytes = 0u64;

    unsafe {
        let mut data = WIN32_FIND_DATAW::default();
        let Ok(handle) = FindFirstFileExW(
            PCWSTR(pattern_w.as_ptr()),
            FindExInfoBasic,
            &mut data as *mut _ as *mut _,
            FindExSearchNameMatch,
            None,
            FIND_FIRST_EX_LARGE_FETCH,
        ) else {
            return RawNode {
                name: display_name.into_boxed_str(),
                flags: FLAG_IS_DIR,
                ext_cat: 0,
                physical_size: 0,
                logical_size: 0,
                file_count: 0,
                children: Vec::new(),
            };
        };

        if handle != INVALID_HANDLE_VALUE {
            loop {
                if cancel.load(Ordering::Relaxed) {
                    break;
                }
                let name_len = data
                    .cFileName
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(data.cFileName.len());
                let name_slice = &data.cFileName[..name_len];
                let is_dot = (name_len == 1 && name_slice[0] == b'.' as u16)
                    || (name_len == 2
                        && name_slice[0] == b'.' as u16
                        && name_slice[1] == b'.' as u16);

                if !is_dot && name_len > 0 {
                    let name = String::from_utf16_lossy(name_slice);
                    let attrs = data.dwFileAttributes;
                    let is_dir = (attrs & FILE_ATTRIBUTE_DIRECTORY.0) != 0;
                    let is_reparse = (attrs & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0;
                    let reparse_tag = data.dwReserved0;

                    if is_dir {
                        if is_reparse {
                            if is_cloud_reparse_tag(reparse_tag) {
                                // OneDrive / Cloud folder: ALWAYS descend (never hydrate!)
                                let child_ext = format!(r"{}\{}", ext_dir_path, name);
                                subdirs_to_scan.push((child_ext, name));
                            } else if opts.skip_mount_points
                                && (is_mount_or_symlink_tag(reparse_tag) || reparse_tag != 0)
                            {
                                // NTFS mounted volume, junction or symlink: DO NOT follow!
                                let clean_disp = format!(
                                    r"{}\{}",
                                    ext_dir_path.trim_start_matches(r"\\?\"),
                                    name
                                );
                                progress.skipped_mounts.fetch_add(1, Ordering::Relaxed);
                                if let Ok(mut guard) = skipped_mounts.lock() {
                                    if guard.len() < 128 {
                                        guard.push(clean_disp);
                                    }
                                }
                                files.push(RawNode {
                                    name: name.into_boxed_str(),
                                    flags: FLAG_IS_DIR | FLAG_SKIPPED_MOUNT,
                                    ext_cat: 0,
                                    physical_size: 0,
                                    logical_size: 0,
                                    file_count: 0,
                                    children: Vec::new(),
                                });
                            } else {
                                let child_ext = format!(r"{}\{}", ext_dir_path, name);
                                subdirs_to_scan.push((child_ext, name));
                            }
                        } else {
                            let child_ext = format!(r"{}\{}", ext_dir_path, name);
                            subdirs_to_scan.push((child_ext, name));
                        }
                    } else {
                        let logical =
                            ((data.nFileSizeHigh as u64) << 32) | (data.nFileSizeLow as u64);
                        let is_cloud = (attrs
                            & (FILE_ATTRIBUTE_OFFLINE.0
                                | FILE_ATTRIBUTE_RECALL_ON_OPEN.0
                                | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS.0))
                            != 0
                            || (is_reparse && is_cloud_reparse_tag(reparse_tag));
                        let is_sparse_or_comp = (attrs
                            & (FILE_ATTRIBUTE_SPARSE_FILE.0 | FILE_ATTRIBUTE_COMPRESSED.0))
                            != 0;

                        let physical = if opts.cloud_physical_only && (is_cloud || is_sparse_or_comp)
                        {
                            let child_ext = format!(r"{}\{}", ext_dir_path, name);
                            let p = query_physical_size_no_hydrate(&child_ext, logical);
                            if is_cloud && p < logical {
                                progress.cloud_placeholders.fetch_add(1, Ordering::Relaxed);
                                cloud_saved_bytes
                                    .fetch_add(logical.saturating_sub(p), Ordering::Relaxed);
                            }
                            p
                        } else {
                            logical
                        };

                        let mut flags = 0u16;
                        if is_cloud && physical < logical {
                            flags |= FLAG_CLOUD_PLACEHOLDER;
                        }

                        local_files += 1;
                        local_bytes = local_bytes.saturating_add(physical);

                        files.push(RawNode {
                            ext_cat: ExtCategory::from_filename(&name) as u8,
                            name: name.into_boxed_str(),
                            flags,
                            physical_size: physical,
                            logical_size: logical,
                            file_count: 1,
                            children: Vec::new(),
                        });
                    }
                }

                if FindNextFileW(handle, &mut data).is_err() {
                    break;
                }
            }
            let _ = FindClose(handle);
        }
    }

    if local_files > 0 {
        progress
            .files_scanned
            .fetch_add(local_files, Ordering::Relaxed);
        progress
            .bytes_scanned
            .fetch_add(local_bytes, Ordering::Relaxed);
    }

    // Parallelize top-level and mid-level directories via rayon without excessive task overhead
    let mut sub_nodes: Vec<RawNode> = if depth <= 4 && subdirs_to_scan.len() > 1 {
        subdirs_to_scan
            .into_par_iter()
            .map(|(sub_ext, sub_name)| {
                scan_dir_raw(
                    sub_ext,
                    sub_name,
                    opts,
                    cancel,
                    progress,
                    skipped_mounts,
                    cloud_saved_bytes,
                    depth + 1,
                )
            })
            .collect()
    } else {
        subdirs_to_scan
            .into_iter()
            .map(|(sub_ext, sub_name)| {
                scan_dir_raw(
                    sub_ext,
                    sub_name,
                    opts,
                    cancel,
                    progress,
                    skipped_mounts,
                    cloud_saved_bytes,
                    depth + 1,
                )
            })
            .collect()
    };

    sub_nodes.append(&mut files);

    let mut total_phys = 0u64;
    let mut total_logi = 0u64;
    let mut total_files = 0u32;
    for child in &sub_nodes {
        total_phys = total_phys.saturating_add(child.physical_size);
        total_logi = total_logi.saturating_add(child.logical_size);
        total_files = total_files.saturating_add(child.file_count);
    }

    sub_nodes.sort_unstable_by(|a, b| {
        b.physical_size
            .cmp(&a.physical_size)
            .then_with(|| b.logical_size.cmp(&a.logical_size))
    });

    RawNode {
        name: display_name.into_boxed_str(),
        flags: FLAG_IS_DIR,
        ext_cat: 0,
        physical_size: total_phys,
        logical_size: total_logi,
        file_count: total_files,
        children: sub_nodes,
    }
}

fn flatten_raw(
    raw: RawNode,
    parent: u32,
    nodes: &mut Vec<FsNode>,
    names_arena: &mut String,
) -> u32 {
    let idx = nodes.len() as u32;
    let name_off = names_arena.len() as u32;
    let truncated_len = raw.name.len().min(u16::MAX as usize);
    names_arena.push_str(&raw.name[..truncated_len]);

    nodes.push(FsNode {
        name_off,
        name_len: truncated_len as u16,
        flags: raw.flags,
        parent,
        first_child: u32::MAX,
        next_sibling: u32::MAX,
        physical_size: raw.physical_size,
        logical_size: raw.logical_size,
        file_count: raw.file_count,
        ext_cat: raw.ext_cat,
    });

    let mut prev_child = u32::MAX;
    for child in raw.children {
        let child_idx = flatten_raw(child, idx, nodes, names_arena);
        if prev_child == u32::MAX {
            nodes[idx as usize].first_child = child_idx;
        } else {
            nodes[prev_child as usize].next_sibling = child_idx;
        }
        prev_child = child_idx;
    }

    idx
}

#[cfg(windows)]
fn query_volume_space(root: &str) -> (u64, u64, u64) {
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

    let mut clean = root.trim().to_string();
    if !clean.ends_with('\\') {
        clean.push('\\');
    }
    let w: Vec<u16> = clean.encode_utf16().chain(Some(0)).collect();
    let mut free_caller = 0u64;
    let mut total = 0u64;
    let mut free = 0u64;
    unsafe {
        if GetDiskFreeSpaceExW(
            PCWSTR(w.as_ptr()),
            Some(&mut free_caller),
            Some(&mut total),
            Some(&mut free),
        )
        .is_ok()
        {
            return (total, free, total.saturating_sub(free));
        }
    }
    (0, 0, 0)
}

/// Scans a drive root (e.g. `C:\`) or any directory into a compact `DiskTree`.
#[cfg(windows)]
pub fn scan_directory(
    path: &Path,
    opts: ScanOptions,
    cancel: &AtomicBool,
    progress: Arc<ScanProgress>,
) -> Result<DiskTree, String> {
    if !path.exists() {
        return Err(format!("La ruta no existe: {}", path.display()));
    }
    let started = Instant::now();
    let root_str = path.to_string_lossy().to_string();
    let ext_root = to_extended_win32_path(&root_str);
    let root_label = if root_str.len() <= 3 {
        root_str.clone()
    } else {
        path.file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| root_str.clone())
    };

    let skipped_mounts = Arc::new(Mutex::new(Vec::new()));
    let cloud_saved = Arc::new(AtomicU64::new(0));

    let mut root_raw = scan_dir_raw(
        ext_root,
        root_label,
        opts,
        cancel,
        &progress,
        &skipped_mounts,
        &cloud_saved,
        0,
    );

    let is_volume_root = root_str.len() <= 3 && root_str.as_bytes().get(1) == Some(&b':');
    let (total_volume_bytes, free_volume_bytes, used_volume_bytes) = if is_volume_root {
        query_volume_space(&root_str)
    } else {
        (0, 0, 0)
    };

    // Add synthetic system overhead block if scanning volume root and NTFS/VSS/MFT overhead is notable
    if is_volume_root
        && !cancel.load(Ordering::Relaxed)
        && used_volume_bytes > root_raw.physical_size.saturating_add(512 * 1024 * 1024)
    {
        let diff = used_volume_bytes.saturating_sub(root_raw.physical_size);
        root_raw.children.push(RawNode {
            name: "[Sistema / VSS, MFT y archivos protegidos]".into(),
            flags: FLAG_SYSTEM_OVERHEAD,
            ext_cat: ExtCategory::System as u8,
            physical_size: diff,
            logical_size: diff,
            file_count: 0,
            children: Vec::new(),
        });
        root_raw
            .children
            .sort_unstable_by(|a, b| b.physical_size.cmp(&a.physical_size));
        root_raw.physical_size = root_raw.physical_size.saturating_add(diff);
    }

    let mut nodes = Vec::with_capacity(
        progress
            .files_scanned
            .load(Ordering::Relaxed)
            .saturating_add(progress.dirs_scanned.load(Ordering::Relaxed))
            .min(2_000_000) as usize
            + 16,
    );
    let mut names_arena = String::with_capacity(nodes.capacity() * 14);
    flatten_raw(root_raw, u32::MAX, &mut nodes, &mut names_arena);

    let skipped = skipped_mounts
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();

    Ok(DiskTree {
        root_path: root_str,
        nodes,
        names_arena,
        total_volume_bytes,
        free_volume_bytes,
        used_volume_bytes,
        skipped_mounts: skipped,
        cloud_placeholder_count: progress.cloud_placeholders.load(Ordering::Relaxed),
        cloud_logical_saved_bytes: cloud_saved.load(Ordering::Relaxed),
        scan_duration_ms: started.elapsed().as_millis() as u64,
    })
}

#[cfg(not(windows))]
pub fn scan_directory(
    _path: &Path,
    _opts: ScanOptions,
    _cancel: &AtomicBool,
    _progress: Arc<ScanProgress>,
) -> Result<DiskTree, String> {
    Err("Solo disponible en Windows".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reparse_tag_classification_is_exact() {
        assert!(is_mount_or_symlink_tag(IO_REPARSE_TAG_MOUNT_POINT));
        assert!(is_mount_or_symlink_tag(IO_REPARSE_TAG_SYMLINK));
        assert!(!is_cloud_reparse_tag(IO_REPARSE_TAG_MOUNT_POINT));
        assert!(!is_cloud_reparse_tag(IO_REPARSE_TAG_SYMLINK));

        // Windows Cloud Files tags: IO_REPARSE_TAG_CLOUD (0x9000001A) .. CLOUD_F (0x9000F01A)
        assert!(is_cloud_reparse_tag(0x9000_001A));
        assert!(is_cloud_reparse_tag(0x9000_101A));
        assert!(is_cloud_reparse_tag(0x9000_C01A));
        assert!(!is_mount_or_symlink_tag(0x9000_101A));
    }

    #[test]
    fn scan_current_crates_folder_and_prune() {
        let cancel = AtomicBool::new(false);
        let prog = Arc::new(ScanProgress::default());
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut tree = scan_directory(dir, ScanOptions::default(), &cancel, prog)
            .expect("scan_directory should succeed on crate folder");
        assert!(!tree.nodes.is_empty());
        let root_phys = tree.nodes[0].physical_size;
        assert!(root_phys > 0);
        let children = tree.children_of(0);
        assert!(!children.is_empty());

        let first = children[0];
        let first_size = tree.nodes[first as usize].physical_size;
        tree.mark_deleted(first);
        assert_eq!(tree.nodes[0].physical_size, root_phys - first_size);
    }
}
