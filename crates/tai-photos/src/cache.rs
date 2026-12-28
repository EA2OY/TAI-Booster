//! Caché incremental persistente por unidad (`%APPDATA%\TaiSoluciones\TAI-Booster\photo-cache\drive_<X>.json`).
//! Evita re-hashear bibliotecas de 200k+ fotos cuando `(ruta, tamaño, mtime)` no han cambiado.
//! Carga y guardado en bloque atómico (`.tmp` + `rename`) — 0 conexiones SQLite por archivo.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedPhotoEntry {
    pub size_bytes: u64,
    pub mtime_secs: u64,
    #[serde(default)]
    pub partial_hash: Option<String>,
    #[serde(default)]
    pub full_hash: Option<String>,
    #[serde(default)]
    pub dhash: Option<u64>,
    #[serde(default)]
    pub date_taken: Option<String>,
    #[serde(default)]
    pub date_source: String,
    #[serde(default)]
    pub camera_make: String,
    #[serde(default)]
    pub camera_model: String,
    #[serde(default)]
    pub width: u32,
    #[serde(default)]
    pub height: u32,
    #[serde(default)]
    pub has_gps: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DrivePhotoCache {
    pub drive_key: String,
    pub entries: HashMap<String, CachedPhotoEntry>,
}

fn cache_dir() -> PathBuf {
    let base = std::env::var("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir());
    let dir = base
        .join("TaiSoluciones")
        .join("TAI-Booster")
        .join("photo-cache");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

pub fn drive_key_for_path(path: &Path) -> String {
    let s = path.to_string_lossy();
    let clean = s.trim_start_matches(r"\\?\");
    if let Some(ch) = clean.chars().next() {
        if clean.as_bytes().get(1) == Some(&b':') {
            return format!("drive_{}", ch.to_ascii_uppercase());
        }
    }
    "drive_unc".to_string()
}

pub fn load_drive_cache(drive_key: &str) -> DrivePhotoCache {
    let p = cache_dir().join(format!("{}.json", drive_key));
    std::fs::read_to_string(&p)
        .ok()
        .and_then(|txt| serde_json::from_str::<DrivePhotoCache>(&txt).ok())
        .unwrap_or_else(|| DrivePhotoCache {
            drive_key: drive_key.to_string(),
            entries: HashMap::new(),
        })
}

pub fn save_drive_cache(cache: &DrivePhotoCache) -> Result<(), String> {
    let dir = cache_dir();
    let final_path = dir.join(format!("{}.json", cache.drive_key));
    let tmp_path = dir.join(format!("{}.json.tmp", cache.drive_key));
    let json = serde_json::to_string(cache).map_err(|e| e.to_string())?;
    std::fs::write(&tmp_path, json).map_err(|e| format!("Error guardando caché: {e}"))?;
    let _ = std::fs::remove_file(&final_path);
    std::fs::rename(&tmp_path, &final_path).map_err(|e| format!("Error renombrando caché: {e}"))?;
    Ok(())
}
