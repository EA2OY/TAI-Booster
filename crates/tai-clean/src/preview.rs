//! Vista previa archivo-por-archivo estilo CCleaner Pro (auditoría antes de limpiar).

use std::time::UNIX_EPOCH;

use serde::{Deserialize, Serialize};

use crate::junk::JunkTargetResult;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreviewFileItem {
    pub file_name: String,
    pub full_path: String,
    pub size_bytes: u64,
    pub modified_str: String,
}

fn format_unix_ymdhms(secs: u64) -> String {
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
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    format!("{:04}-{:02}-{:02} {:02}:{:02}", year, m, d, hh, mm)
}

/// Builds a size-sorted preview list of files inside a `JunkTargetResult` (filtered by optional `query`).
pub fn build_preview_for_target(
    target: &JunkTargetResult,
    query: &str,
    max_items: usize,
) -> Vec<PreviewFileItem> {
    let q = query.trim().to_ascii_lowercase();
    let mut items: Vec<PreviewFileItem> = target
        .paths
        .iter()
        .filter_map(|p| {
            let full = p.to_string_lossy().to_string();
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| full.clone());
            if !q.is_empty()
                && !name.to_ascii_lowercase().contains(&q)
                && !full.to_ascii_lowercase().contains(&q)
            {
                return None;
            }
            let meta = std::fs::metadata(p).ok();
            let size_bytes = meta.as_ref().map(|m| m.len()).unwrap_or(0);
            let modified_str = meta
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| format_unix_ymdhms(d.as_secs()))
                .unwrap_or_else(|| "—".into());
            Some(PreviewFileItem {
                file_name: name,
                full_path: full,
                size_bytes,
                modified_str,
            })
        })
        .collect();

    items.sort_unstable_by(|a, b| b.size_bytes.cmp(&a.size_bytes));
    items.truncate(max_items);
    items
}
