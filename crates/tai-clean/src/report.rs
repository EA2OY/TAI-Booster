//! Reporte detallado post-limpieza estilo CCleaner Pro (desglose por categoría, borrados vs.
//! omitidos en uso con rutas exactas para inspeccionar bloqueos, tiempo total y exportador Markdown).

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanCategoryReport {
    pub target_id: String,
    pub category_label: String,
    pub bytes_freed: u64,
    pub files_deleted: u32,
    pub files_skipped: u32,
    pub locked_paths: Vec<PathBuf>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DetailedCleanReport {
    pub total_bytes_freed: u64,
    pub total_files_deleted: u32,
    pub total_files_skipped: u32,
    pub elapsed_ms: u64,
    pub cancelled: bool,
    pub categories: Vec<CleanCategoryReport>,
    pub all_locked_paths: Vec<PathBuf>,
    pub errors: Vec<String>,
}

impl DetailedCleanReport {
    pub fn to_markdown(&self) -> String {
        let mut out = String::new();
        out.push_str("# Informe de Limpieza — TAI Booster 3.0 (Tai Soluciones)\n\n");
        out.push_str(&format!(
            "- **Espacio liberado:** {}\n- **Archivos eliminados:** {}\n- **Omitidos (en uso/recientes):** {}\n- **Duración:** {:.2} s\n\n",
            tai_core::format_bytes(self.total_bytes_freed),
            self.total_files_deleted,
            self.total_files_skipped,
            self.elapsed_ms as f64 / 1000.0
        ));
        out.push_str("## Desglose por Categoría\n");
        for cat in &self.categories {
            out.push_str(&format!(
                "- **{}**: {} liberados ({} borrados, {} omitidos)\n",
                cat.category_label,
                tai_core::format_bytes(cat.bytes_freed),
                cat.files_deleted,
                cat.files_skipped
            ));
        }
        if !self.all_locked_paths.is_empty() {
            out.push_str("\n## Archivos bloqueados por procesos activos (muestra)\n");
            for p in self.all_locked_paths.iter().take(30) {
                out.push_str(&format!("- `{}`\n", p.display()));
            }
        }
        out
    }
}
