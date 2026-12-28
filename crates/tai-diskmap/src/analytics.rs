//! Analítica instantánea sobre `DiskTree`: Desglose por categoría de archivo (Modelos IA, Vídeo,
//! Juegos, Comprimidos, etc.) + Top 100 Archivos Gigantes con filtros por tamaño mínimo y antigüedad.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::scanner::{DiskTree, ExtCategory};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CategoryBreakdown {
    pub category: ExtCategory,
    pub label: String,
    pub total_bytes: u64,
    pub file_count: u32,
    pub pct: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GiantFileItem {
    pub node_idx: u32,
    pub name: String,
    pub full_path: String,
    pub size_bytes: u64,
    pub category: ExtCategory,
    pub modified_str: String,
    pub age_days: u32,
}

/// Aggregates physical bytes and file counts by `ExtCategory` over all descendants of `focus_dir`.
pub fn analyze_tree_categories(tree: &DiskTree, focus_dir: u32) -> Vec<CategoryBreakdown> {
    let mut sums = [(0u64, 0u32); 10];
    let mut stack = vec![focus_dir];
    let mut grand_total = 0u64;

    while let Some(idx) = stack.pop() {
        let Some(n) = tree.nodes.get(idx as usize) else {
            continue;
        };
        if n.is_deleted() {
            continue;
        }
        if n.is_dir() {
            let mut c = n.first_child;
            while c != u32::MAX {
                stack.push(c);
                c = tree.nodes.get(c as usize).map(|x| x.next_sibling).unwrap_or(u32::MAX);
            }
        } else if !n.is_system_overhead() && n.physical_size > 0 {
            let ci = (n.ext_cat as usize).min(9);
            sums[ci].0 = sums[ci].0.saturating_add(n.physical_size);
            sums[ci].1 = sums[ci].1.saturating_add(1);
            grand_total = grand_total.saturating_add(n.physical_size);
        }
    }

    let mut out = Vec::new();
    for (i, &(bytes, cnt)) in sums.iter().enumerate() {
        if cnt == 0 && bytes == 0 {
            continue;
        }
        let cat = ExtCategory::from_u8(i as u8);
        let pct = if grand_total > 0 {
            (bytes as f64 / grand_total as f64 * 100.0) as f32
        } else {
            0.0
        };
        out.push(CategoryBreakdown {
            category: cat,
            label: cat.label_es().to_string(),
            total_bytes: bytes,
            file_count: cnt,
            pct,
        });
    }
    out.sort_unstable_by(|a, b| b.total_bytes.cmp(&a.total_bytes));
    out
}

fn fmt_ymd(secs: u64) -> String {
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
    format!("{:04}-{:02}-{:02}", year, m, d)
}

/// Returns the Top N largest files in `focus_dir` matching `min_bytes`, `min_age_days` and `cat_filter`.
pub fn top_giant_files(
    tree: &DiskTree,
    focus_dir: u32,
    min_bytes: u64,
    min_age_days: u32,
    cat_filter: Option<ExtCategory>,
    limit: usize,
) -> Vec<GiantFileItem> {
    let mut candidates: Vec<(u32, u64)> = Vec::new();
    let mut stack = vec![focus_dir];

    while let Some(idx) = stack.pop() {
        let Some(n) = tree.nodes.get(idx as usize) else {
            continue;
        };
        if n.is_deleted() {
            continue;
        }
        if n.is_dir() {
            let mut c = n.first_child;
            while c != u32::MAX {
                stack.push(c);
                c = tree.nodes.get(c as usize).map(|x| x.next_sibling).unwrap_or(u32::MAX);
            }
        } else if !n.is_system_overhead() && n.physical_size >= min_bytes {
            if let Some(fc) = cat_filter {
                if n.ext_cat != fc as u8 {
                    continue;
                }
            }
            candidates.push((idx, n.physical_size));
        }
    }

    candidates.sort_unstable_by(|a, b| b.1.cmp(&a.1));
    let now = SystemTime::now();
    let min_age_dur = Duration::from_secs(min_age_days as u64 * 86_400);

    let mut out = Vec::with_capacity(limit);
    // Inspect top 600 candidates when age filter is active to keep latency < 15ms
    let inspect_cap = if min_age_days > 0 { 600 } else { limit };
    for (idx, sz) in candidates.into_iter().take(inspect_cap) {
        let full = tree.full_path(idx);
        let (mod_str, age_days) = std::fs::metadata(&full)
            .and_then(|m| m.modified())
            .ok()
            .map(|mt| {
                let age = now.duration_since(mt).unwrap_or_default();
                let days = (age.as_secs() / 86_400) as u32;
                let s = mt
                    .duration_since(UNIX_EPOCH)
                    .map(|d| fmt_ymd(d.as_secs()))
                    .unwrap_or_else(|_| "—".into());
                (s, days)
            })
            .unwrap_or_else(|| ("—".into(), 0));

        if min_age_days > 0 && Duration::from_secs(age_days as u64 * 86_400) < min_age_dur {
            continue;
        }
        let n = &tree.nodes[idx as usize];
        out.push(GiantFileItem {
            node_idx: idx,
            name: tree.node_name(idx).to_string(),
            full_path: full,
            size_bytes: sz,
            category: ExtCategory::from_u8(n.ext_cat),
            modified_str: mod_str,
            age_days,
        });
        if out.len() >= limit {
            break;
        }
    }
    out
}
