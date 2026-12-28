//! `tai-photos` — Organizador y Deduplicador de Bibliotecas de Fotos y Vídeos Pro (100% Rust puro).
//!
//! Evolución nativa en Rust de KachoFotos:
//! - Deduplicación exacta paralela en 3 fases (`rayon` + BLAKE2b-256: Tamaño → 64 KB inicio+fin → Completo)
//! - Similitud visual opcional (`dHash` 64 bits vía Windows Imaging Component, Hamming ≤ 3, con bucketing)
//! - Lector nativo EXIF (JPEG/TIFF/WebP/RAW) + ISO BMFF (`MP4`/`MOV`/`HEIC`) + sidecars `.picasa.ini` / Google Takeout `.json`
//! - Reparación de fechas en cascada (EXIF → Takeout → Regex nombre → Proximidad temporal ±15 vecinos)
//! - Clasificador automático de origen (Cámara / WhatsApp / Telegram / Capturas / Vídeos)
//! - 8 reglas Smart Keeper + Smart Merge real + Caché incremental por unidad
//! - Modos In-Situ (Papelera `FOFX_RECYCLEONDELETE` o Cuarentena atómica en el mismo disco) y Consolidación Solo Lectura
//!   con 4 plantillas (incl. preservación inteligente de carpetas nombradas), colisiones `_{hash8}`, CSV/HTML, Rollback
//!   y Limpieza Diferida Post-Copia verificada.

pub mod cache;
pub mod engine;
pub mod metadata;
pub mod planner;
pub mod wic;

pub use cache::{load_drive_cache, save_drive_cache, CachedPhotoEntry, DrivePhotoCache};
pub use engine::{
    build_photo_cache_only, scan_and_deduplicate_photos, KeeperRule, PhotoDuplicateGroup,
    PhotoItem, PhotoScanOptions, PhotoScanProgress, PhotoScanReport,
};
pub use metadata::{
    classify_media_kind, classify_source_kind, extract_media_metadata, parse_date_from_filename,
    MediaKind, MediaMetadata, MediaSourceKind,
};
pub use planner::{
    build_execution_plan, cleanup_verified_originals, execute_photo_plan, export_plan_csv,
    export_plan_html, list_photo_sessions, rollback_photo_session, ExecutionProgress,
    OrgTemplate, PhotoExecutionReport, PhotoOpKind, PhotoPlan, PhotoPlanEntry, PhotoPlanOptions,
    PhotoSessionRecord, PhotoWorkMode,
};
pub use wic::{compute_dhash_64, hamming_distance_64, render_thumbnail_rgba};
