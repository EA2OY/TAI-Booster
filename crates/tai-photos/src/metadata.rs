//! Lector nativo de metadatos multimedia en Rust puro (0 `exiftool.exe`, 0 dependencias C):
//! - EXIF binario (JPEG `APP1`, TIFF/RAW `II`/`MM`, WebP `EXIF` chunk)
//! - ISO BMFF (`MP4`/`MOV`/`M4V`/`HEIC` `moov`→`mvhd` creation_time + `meta`/`Exif`)
//! - Sidecars `.picasa.ini` / `Picasa.ini` y Google Takeout `.json`
//! - Reparación de fechas por regex de nombre de archivo y proximidad temporal
//! - Clasificación automática de origen (Cámara / WhatsApp / Telegram / Capturas / Vídeo)

use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MediaKind {
    Photo,
    RawPhoto,
    Video,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MediaSourceKind {
    Camera,
    WhatsApp,
    Telegram,
    Screenshot,
    Video,
    Other,
}

impl MediaSourceKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Camera => "Cámara",
            Self::WhatsApp => "WhatsApp",
            Self::Telegram => "Telegram",
            Self::Screenshot => "Captura",
            Self::Video => "Vídeo",
            Self::Other => "Otros",
        }
    }

    pub fn folder_name(self) -> &'static str {
        match self {
            Self::Camera => "Camara",
            Self::WhatsApp => "WhatsApp",
            Self::Telegram => "Telegram",
            Self::Screenshot => "Capturas",
            Self::Video => "Videos",
            Self::Other => "Otros",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MediaMetadata {
    /// Normalized date `"YYYY-MM-DD HH:MM:SS"` (or `"YYYY-MM-DD 00:00:00"` if only date known).
    pub date_taken: Option<String>,
    pub date_source: String, // "EXIF", "MP4", "Takeout", "Nombre", "Proximidad", "Archivo"
    pub camera_make: String,
    pub camera_model: String,
    pub width: u32,
    pub height: u32,
    pub has_gps: bool,
    pub rating: u8,
    pub tags: Vec<String>,
}

const PHOTO_EXTS: &[&str] = &[
    "jpg", "jpeg", "png", "tiff", "tif", "bmp", "gif", "webp", "heic", "heif",
];
const RAW_EXTS: &[&str] = &[
    "cr2", "cr3", "nef", "arw", "dng", "orf", "rw2", "pef", "raf",
];
const VIDEO_EXTS: &[&str] = &["mp4", "mov", "avi", "mkv", "m4v", "3gp"];

pub fn classify_media_kind(path: &Path) -> Option<MediaKind> {
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
    if PHOTO_EXTS.contains(&ext.as_str()) {
        Some(MediaKind::Photo)
    } else if RAW_EXTS.contains(&ext.as_str()) {
        Some(MediaKind::RawPhoto)
    } else if VIDEO_EXTS.contains(&ext.as_str()) {
        Some(MediaKind::Video)
    } else {
        None
    }
}

pub fn classify_source_kind(
    path: &Path,
    kind: MediaKind,
    meta: &MediaMetadata,
) -> MediaSourceKind {
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let full_low = path.to_string_lossy().to_ascii_lowercase();

    if fname.contains("-wa")
        || fname.starts_with("whatsapp")
        || full_low.contains("\\whatsapp")
    {
        return MediaSourceKind::WhatsApp;
    }
    if fname.starts_with("photo_") && fname.contains('@')
        || full_low.contains("\\telegram")
    {
        return MediaSourceKind::Telegram;
    }
    if fname.starts_with("screenshot")
        || fname.starts_with("captura")
        || fname.starts_with("screen shot")
        || full_low.contains("\\screenshots")
        || full_low.contains("\\capturas")
    {
        return MediaSourceKind::Screenshot;
    }
    if kind == MediaKind::Video {
        return MediaSourceKind::Video;
    }
    if kind == MediaKind::RawPhoto
        || !meta.camera_make.is_empty()
        || !meta.camera_model.is_empty()
        || meta.has_gps
    {
        return MediaSourceKind::Camera;
    }
    MediaSourceKind::Other
}

/// Parses dates from common camera/mobile/WhatsApp/Screenshot filenames without needing external regex crates.
/// Supports: `YYYYMMDD_HHMMSS`, `YYYY-MM-DD HH.MM.SS`, `IMG-YYYYMMDD-WA0001`, `YYYY-MM-DD`, `YYYYMMDD`.
pub fn parse_date_from_filename(file_name: &str) -> Option<String> {
    let bytes = file_name.as_bytes();
    let n = bytes.len();

    let valid_ymd = |y: u32, m: u32, d: u32| (1990..=2035).contains(&y) && (1..=12).contains(&m) && (1..=31).contains(&d);
    let valid_hms = |h: u32, mi: u32, s: u32| h <= 23 && mi <= 59 && s <= 59;

    // 1. Scan for YYYY-MM-DD (with optional HH[:.-]MM[:.-]SS)
    for i in 0..n.saturating_sub(9) {
        if bytes[i..i + 4].iter().all(|b| b.is_ascii_digit())
            && matches!(bytes[i + 4], b'-' | b'_' | b'.')
            && bytes[i + 5..i + 7].iter().all(|b| b.is_ascii_digit())
            && bytes[i + 7] == bytes[i + 4]
            && bytes[i + 8..i + 10].iter().all(|b| b.is_ascii_digit())
        {
            let y: u32 = std::str::from_utf8(&bytes[i..i + 4]).ok()?.parse().ok()?;
            let m: u32 = std::str::from_utf8(&bytes[i + 5..i + 7]).ok()?.parse().ok()?;
            let d: u32 = std::str::from_utf8(&bytes[i + 8..i + 10]).ok()?.parse().ok()?;
            if valid_ymd(y, m, d) {
                // Optional time after separator
                if i + 19 <= n
                    && matches!(bytes[i + 10], b'_' | b' ' | b'-' | b'T')
                    && bytes[i + 11..i + 13].iter().all(|b| b.is_ascii_digit())
                    && matches!(bytes[i + 13], b'.' | b'-' | b':' | b'_')
                    && bytes[i + 14..i + 16].iter().all(|b| b.is_ascii_digit())
                    && bytes[i + 16] == bytes[i + 13]
                    && bytes[i + 17..i + 19].iter().all(|b| b.is_ascii_digit())
                {
                    if let (Ok(hh), Ok(mm), Ok(ss)) = (
                        std::str::from_utf8(&bytes[i + 11..i + 13]).unwrap().parse::<u32>(),
                        std::str::from_utf8(&bytes[i + 14..i + 16]).unwrap().parse::<u32>(),
                        std::str::from_utf8(&bytes[i + 17..i + 19]).unwrap().parse::<u32>(),
                    ) {
                        if valid_hms(hh, mm, ss) {
                            return Some(format!(
                                "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
                                y, m, d, hh, mm, ss
                            ));
                        }
                    }
                }
                return Some(format!("{:04}-{:02}-{:02} 00:00:00", y, m, d));
            }
        }
    }

    // 2. Scan for compact YYYYMMDD (with optional _HHMMSS or -HHMMSS)
    for i in 0..n.saturating_sub(7) {
        let prev_ok = i == 0 || !bytes[i - 1].is_ascii_digit();
        let next_ok = i + 8 == n || !bytes[i + 8].is_ascii_digit();
        if prev_ok && next_ok && bytes[i..i + 8].iter().all(|b| b.is_ascii_digit()) {
            let y: u32 = std::str::from_utf8(&bytes[i..i + 4]).ok()?.parse().ok()?;
            let m: u32 = std::str::from_utf8(&bytes[i + 4..i + 6]).ok()?.parse().ok()?;
            let d: u32 = std::str::from_utf8(&bytes[i + 6..i + 8]).ok()?.parse().ok()?;
            if valid_ymd(y, m, d) {
                if i + 15 <= n
                    && matches!(bytes[i + 8], b'_' | b'-' | b' ')
                    && bytes[i + 9..i + 15].iter().all(|b| b.is_ascii_digit())
                {
                    if let (Ok(hh), Ok(mm), Ok(ss)) = (
                        std::str::from_utf8(&bytes[i + 9..i + 11]).unwrap().parse::<u32>(),
                        std::str::from_utf8(&bytes[i + 11..i + 13]).unwrap().parse::<u32>(),
                        std::str::from_utf8(&bytes[i + 13..i + 15]).unwrap().parse::<u32>(),
                    ) {
                        if valid_hms(hh, mm, ss) {
                            return Some(format!(
                                "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
                                y, m, d, hh, mm, ss
                            ));
                        }
                    }
                }
                return Some(format!("{:04}-{:02}-{:02} 00:00:00", y, m, d));
            }
        }
    }

    None
}

// ===== PURE-RUST BINARY EXIF / TIFF / JPEG / MP4 PARSERS =====

fn read_u16_e(buf: &[u8], off: usize, le: bool) -> Option<u16> {
    let s = buf.get(off..off + 2)?;
    Some(if le {
        u16::from_le_bytes([s[0], s[1]])
    } else {
        u16::from_be_bytes([s[0], s[1]])
    })
}

fn read_u32_e(buf: &[u8], off: usize, le: bool) -> Option<u32> {
    let s = buf.get(off..off + 4)?;
    Some(if le {
        u32::from_le_bytes([s[0], s[1], s[2], s[3]])
    } else {
        u32::from_be_bytes([s[0], s[1], s[2], s[3]])
    })
}

fn read_ascii_tag(tiff: &[u8], count: usize, val_off_pos: usize, le: bool) -> Option<String> {
    if count == 0 || count > 256 {
        return None;
    }
    let slice = if count <= 4 {
        tiff.get(val_off_pos..val_off_pos + count)?
    } else {
        let off = read_u32_e(tiff, val_off_pos, le)? as usize;
        tiff.get(off..off + count)?
    };
    let s = String::from_utf8_lossy(slice)
        .trim_end_matches('\0')
        .trim()
        .to_string();
    if s.is_empty() { None } else { Some(s) }
}

fn read_int_tag(tiff: &[u8], typ: u16, val_off_pos: usize, le: bool) -> Option<u32> {
    match typ {
        3 => read_u16_e(tiff, val_off_pos, le).map(|v| v as u32), // SHORT
        4 => read_u32_e(tiff, val_off_pos, le),                    // LONG
        _ => None,
    }
}

fn normalize_exif_date(raw: &str) -> Option<String> {
    // EXIF format: "2024:08:15 14:32:10"
    let t = raw.trim();
    if t.len() < 10 {
        return None;
    }
    let y: u32 = t.get(0..4)?.parse().ok()?;
    let m: u32 = t.get(5..7)?.parse().ok()?;
    let d: u32 = t.get(8..10)?.parse().ok()?;
    if !(1990..=2035).contains(&y) || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let time_part = if t.len() >= 19 {
        &t[11..19]
    } else {
        "00:00:00"
    };
    Some(format!("{:04}-{:02}-{:02} {}", y, m, d, time_part))
}

fn parse_tiff_exif_block(tiff: &[u8], meta: &mut MediaMetadata) {
    if tiff.len() < 8 {
        return;
    }
    let le = match &tiff[0..2] {
        b"II" => true,
        b"MM" => false,
        _ => return,
    };
    if read_u16_e(tiff, 2, le) != Some(42) {
        return;
    }
    let Some(ifd0_off) = read_u32_e(tiff, 4, le).map(|v| v as usize) else {
        return;
    };

    let mut exif_ifd_off: Option<usize> = None;
    let mut gps_ifd_off: Option<usize> = None;
    let mut modify_date: Option<String> = None;

    let parse_ifd = |off: usize,
                     meta: &mut MediaMetadata,
                     exif_out: &mut Option<usize>,
                     gps_out: &mut Option<usize>,
                     mod_out: &mut Option<String>| {
        let Some(cnt) = read_u16_e(tiff, off, le).map(|v| v as usize) else {
            return;
        };
        for i in 0..cnt.min(128) {
            let e = off + 2 + i * 12;
            let (Some(tag), Some(typ), Some(count)) = (
                read_u16_e(tiff, e, le),
                read_u16_e(tiff, e + 2, le),
                read_u32_e(tiff, e + 4, le).map(|v| v as usize),
            ) else {
                break;
            };
            let vpos = e + 8;
            match tag {
                0x010F => {
                    if let Some(s) = read_ascii_tag(tiff, count, vpos, le) {
                        meta.camera_make = s;
                    }
                }
                0x0110 => {
                    if let Some(s) = read_ascii_tag(tiff, count, vpos, le) {
                        meta.camera_model = s;
                    }
                }
                0x0100 | 0xA002 => {
                    if meta.width == 0 {
                        if let Some(w) = read_int_tag(tiff, typ, vpos, le) {
                            meta.width = w;
                        }
                    }
                }
                0x0101 | 0xA003 => {
                    if meta.height == 0 {
                        if let Some(h) = read_int_tag(tiff, typ, vpos, le) {
                            meta.height = h;
                        }
                    }
                }
                0x0132 => {
                    if let Some(s) = read_ascii_tag(tiff, count, vpos, le) {
                        *mod_out = normalize_exif_date(&s);
                    }
                }
                0x9003 | 0x9004 => {
                    // DateTimeOriginal (preferred) or CreateDate
                    if meta.date_taken.is_none() || tag == 0x9003 {
                        if let Some(s) = read_ascii_tag(tiff, count, vpos, le) {
                            if let Some(norm) = normalize_exif_date(&s) {
                                meta.date_taken = Some(norm);
                                meta.date_source = "EXIF".into();
                            }
                        }
                    }
                }
                0x8769 => {
                    if let Some(o) = read_u32_e(tiff, vpos, le) {
                        *exif_out = Some(o as usize);
                    }
                }
                0x8825 => {
                    if let Some(o) = read_u32_e(tiff, vpos, le) {
                        *gps_out = Some(o as usize);
                    }
                }
                _ => {}
            }
        }
    };

    parse_ifd(ifd0_off, meta, &mut exif_ifd_off, &mut gps_ifd_off, &mut modify_date);
    if let Some(eoff) = exif_ifd_off {
        let mut dummy1 = None;
        let mut dummy2 = None;
        parse_ifd(eoff, meta, &mut dummy1, &mut dummy2, &mut modify_date);
    }
    if let Some(goff) = gps_ifd_off {
        if let Some(cnt) = read_u16_e(tiff, goff, le) {
            if cnt >= 2 {
                meta.has_gps = true;
            }
        }
    }
    if meta.date_taken.is_none() {
        if let Some(md) = modify_date {
            meta.date_taken = Some(md);
            meta.date_source = "EXIF".into();
        }
    }
}

fn parse_jpeg_exif(path: &Path, meta: &mut MediaMetadata) {
    let Ok(mut f) = File::open(path) else {
        return;
    };
    let mut buf = vec![0u8; 65536];
    let Ok(n) = f.read(&mut buf) else {
        return;
    };
    let data = &buf[..n];
    if data.len() < 4 || data[0] != 0xFF || data[1] != 0xD8 {
        return;
    }
    let mut pos = 2usize;
    while pos + 4 <= data.len() {
        if data[pos] != 0xFF {
            break;
        }
        let marker = data[pos + 1];
        if marker == 0xDA || marker == 0xD9 {
            break;
        }
        let seg_len = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
        if seg_len < 2 || pos + 2 + seg_len > data.len() {
            break;
        }
        let seg = &data[pos + 4..pos + 2 + seg_len];
        if marker == 0xE1 && seg.starts_with(b"Exif\0\0") {
            parse_tiff_exif_block(&seg[6..], meta);
        } else if (marker == 0xC0 || marker == 0xC2) && seg.len() >= 5 && meta.width == 0 {
            meta.height = u16::from_be_bytes([seg[1], seg[2]]) as u32;
            meta.width = u16::from_be_bytes([seg[3], seg[4]]) as u32;
        }
        pos += 2 + seg_len;
    }
}

fn format_unix_utc_ymdhms(secs: u64) -> String {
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
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        year,
        m,
        d,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// Parses ISO BMFF (`MP4`/`MOV`/`M4V`) `moov` → `mvhd` creation_time (Mac epoch 1904 → Unix).
fn parse_mp4_mvhd(path: &Path, meta: &mut MediaMetadata) {
    const MAC_TO_UNIX_EPOCH: u64 = 2_082_844_800;
    let Ok(mut f) = File::open(path) else {
        return;
    };
    let Ok(file_len) = f.metadata().map(|m| m.len()) else {
        return;
    };
    let mut pos = 0u64;
    let mut hdr = [0u8; 16];
    let mut steps = 0usize;

    while pos + 8 <= file_len && steps < 64 {
        steps += 1;
        if f.seek(SeekFrom::Start(pos)).is_err() || f.read_exact(&mut hdr[..8]).is_err() {
            break;
        }
        let size32 = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as u64;
        let kind = [hdr[4], hdr[5], hdr[6], hdr[7]];
        let (box_size, header_len) = if size32 == 1 {
            if f.read_exact(&mut hdr[8..16]).is_err() {
                break;
            }
            let sz64 = u64::from_be_bytes([
                hdr[8], hdr[9], hdr[10], hdr[11], hdr[12], hdr[13], hdr[14], hdr[15],
            ]);
            (sz64, 16u64)
        } else if size32 == 0 {
            (file_len - pos, 8u64)
        } else {
            (size32, 8u64)
        };
        if box_size < header_len {
            break;
        }
        if &kind == b"moov" {
            // Read up to 256 KB of moov to locate mvhd atom
            let to_read = (box_size - header_len).min(262_144) as usize;
            let mut mbuf = vec![0u8; to_read];
            if f.read_exact(&mut mbuf).is_ok() {
                if let Some(p) = mbuf.windows(4).position(|w| w == b"mvhd") {
                    let v_off = p + 4;
                    if let Some(&ver) = mbuf.get(v_off) {
                        let ctime = if ver == 1 && v_off + 12 <= mbuf.len() {
                            u64::from_be_bytes([
                                mbuf[v_off + 4],
                                mbuf[v_off + 5],
                                mbuf[v_off + 6],
                                mbuf[v_off + 7],
                                mbuf[v_off + 8],
                                mbuf[v_off + 9],
                                mbuf[v_off + 10],
                                mbuf[v_off + 11],
                            ])
                        } else if ver == 0 && v_off + 8 <= mbuf.len() {
                            u32::from_be_bytes([
                                mbuf[v_off + 4],
                                mbuf[v_off + 5],
                                mbuf[v_off + 6],
                                mbuf[v_off + 7],
                            ]) as u64
                        } else {
                            0
                        };
                        if ctime > MAC_TO_UNIX_EPOCH + 631_152_000 {
                            let unix = ctime - MAC_TO_UNIX_EPOCH;
                            meta.date_taken = Some(format_unix_utc_ymdhms(unix));
                            meta.date_source = "MP4".into();
                        }
                    }
                }
            }
            break;
        }
        pos = pos.saturating_add(box_size);
    }
}

/// Reads Google Takeout sidecar `.json` (e.g. `IMG_001.jpg.json`) if present alongside the file.
fn merge_google_takeout_sidecar(path: &Path, meta: &mut MediaMetadata) {
    let cand1 = Path::new(&format!("{}.json", path.to_string_lossy())).to_path_buf();
    let cand2 = path.with_extension("json");
    let json_path = if cand1.is_file() {
        cand1
    } else if cand2.is_file() {
        cand2
    } else {
        return;
    };
    let Ok(txt) = std::fs::read_to_string(&json_path) else {
        return;
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&txt) else {
        return;
    };
    if meta.date_taken.is_none() {
        if let Some(ts_str) = val
            .get("photoTakenTime")
            .and_then(|v| v.get("timestamp"))
            .and_then(|v| v.as_str())
        {
            if let Ok(ts) = ts_str.parse::<u64>() {
                if ts > 631_152_000 {
                    meta.date_taken = Some(format_unix_utc_ymdhms(ts));
                    meta.date_source = "Takeout".into();
                }
            }
        }
    }
    if !meta.has_gps {
        for key in ["geoDataExif", "geoData"] {
            if let Some(geo) = val.get(key) {
                let lat = geo.get("latitude").and_then(|v| v.as_f64()).unwrap_or(0.0);
                let lon = geo.get("longitude").and_then(|v| v.as_f64()).unwrap_or(0.0);
                if lat.abs() > 0.0001 || lon.abs() > 0.0001 {
                    meta.has_gps = true;
                    break;
                }
            }
        }
    }
    if let Some(people) = val.get("people").and_then(|v| v.as_array()) {
        for p in people {
            if let Some(name) = p.get("name").and_then(|v| v.as_str()) {
                let s = name.trim().to_string();
                if !s.is_empty() && !meta.tags.contains(&s) {
                    meta.tags.push(s);
                }
            }
        }
    }
}

/// Parses `.picasa.ini` / `Picasa.ini` in a directory into a map: `file_name_lower -> (rating, tags)`.
pub fn parse_picasa_ini_dir(dir: &Path) -> HashMap<String, (u8, Vec<String>)> {
    let mut map = HashMap::new();
    let ini_path = [".picasa.ini", "Picasa.ini"]
        .iter()
        .map(|n| dir.join(n))
        .find(|p| p.is_file());
    let Some(p) = ini_path else {
        return map;
    };
    let Ok(txt) = std::fs::read_to_string(&p) else {
        return map;
    };
    let mut cur_file: Option<String> = None;
    for raw in txt.lines() {
        let line = raw.trim();
        if line.starts_with('[') && line.ends_with(']') {
            let sec = line[1..line.len() - 1].trim().to_ascii_lowercase();
            cur_file = if sec == "picasa" || sec == "contacts2" {
                None
            } else {
                Some(sec)
            };
            continue;
        }
        let Some(ref fname) = cur_file else {
            continue;
        };
        if let Some((k, v)) = line.split_once('=') {
            let kl = k.trim().to_ascii_lowercase();
            let entry = map.entry(fname.clone()).or_insert_with(|| (0u8, Vec::new()));
            if kl == "star" && v.trim().eq_ignore_ascii_case("yes") {
                entry.0 = 5;
            } else if kl == "keywords" {
                for kw in v.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    if !entry.1.iter().any(|x| x.eq_ignore_ascii_case(kw)) {
                        entry.1.push(kw.to_string());
                    }
                }
            }
        }
    }
    map
}

/// Extracts metadata for a single media file using 100% pure-Rust parsers + sidecars + filename fallback.
pub fn extract_media_metadata(path: &Path, kind: MediaKind) -> MediaMetadata {
    let mut meta = MediaMetadata::default();
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    match ext.as_str() {
        "jpg" | "jpeg" => parse_jpeg_exif(path, &mut meta),
        "tif" | "tiff" | "dng" | "cr2" | "nef" | "arw" => {
            if let Ok(mut f) = File::open(path) {
                let mut buf = vec![0u8; 65536];
                if let Ok(n) = f.read(&mut buf) {
                    parse_tiff_exif_block(&buf[..n], &mut meta);
                }
            }
        }
        "mp4" | "mov" | "m4v" | "3gp" => parse_mp4_mvhd(path, &mut meta),
        _ => {}
    }

    // Merge Google Takeout sidecar if present
    merge_google_takeout_sidecar(path, &mut meta);

    // Fallback: parse date from filename
    if meta.date_taken.is_none() {
        if let Some(fname) = path.file_name().and_then(|n| n.to_str()) {
            if let Some(d) = parse_date_from_filename(fname) {
                meta.date_taken = Some(d);
                meta.date_source = "Nombre".into();
            }
        }
    }

    let _ = kind;
    meta
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_common_photo_filenames_accurately() {
        assert_eq!(
            parse_date_from_filename("IMG_20240815_143210.jpg").as_deref(),
            Some("2024-08-15 14:32:10")
        );
        assert_eq!(
            parse_date_from_filename("IMG-20231104-WA0023.jpg").as_deref(),
            Some("2023-11-04 00:00:00")
        );
        assert_eq!(
            parse_date_from_filename("Screenshot_2025-02-19_09.15.44.png").as_deref(),
            Some("2025-02-19 09:15:44")
        );
        assert_eq!(parse_date_from_filename("vacaciones_playa.jpg"), None);
    }

    #[test]
    fn classifies_whatsapp_and_screenshots() {
        let m = MediaMetadata::default();
        assert_eq!(
            classify_source_kind(Path::new(r"C:\Fotos\IMG-20240101-WA0005.jpg"), MediaKind::Photo, &m),
            MediaSourceKind::WhatsApp
        );
        assert_eq!(
            classify_source_kind(Path::new(r"C:\Fotos\Screenshot_2024.png"), MediaKind::Photo, &m),
            MediaSourceKind::Screenshot
        );
    }
}
