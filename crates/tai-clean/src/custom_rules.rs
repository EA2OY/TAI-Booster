//! Validación y aplicación de Exclusiones (lista blanca) e Inclusiones personalizadas.

use std::path::Path;

/// Returns true if `path` matches any user-configured exclusion (exact file or parent folder prefix).
pub fn is_exclusion_matched(path: &Path, exclusions: &[String]) -> bool {
    if exclusions.is_empty() {
        return false;
    }
    let norm = path
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .trim_end_matches('\\')
        .to_ascii_lowercase();

    for ex in exclusions {
        let ex_norm = ex
            .trim()
            .trim_start_matches(r"\\?\")
            .trim_end_matches('\\')
            .to_ascii_lowercase();
        if ex_norm.is_empty() {
            continue;
        }
        if norm == ex_norm || norm.starts_with(&format!("{}\\", ex_norm)) {
            return true;
        }
    }
    false
}

/// Refuses adding critical OS roots or user profile roots as custom clean include folders.
pub fn is_safe_custom_include(path: &Path) -> Result<(), String> {
    if !path.is_dir() {
        return Err("La carpeta seleccionada no existe.".into());
    }
    let raw = path
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .trim_end_matches('\\')
        .to_ascii_lowercase();
    if raw.len() <= 2 {
        return Err("Bloqueado por seguridad: no se puede incluir la raíz de una unidad.".into());
    }
    if let Ok(prof) = std::env::var("USERPROFILE") {
        let pl = prof.trim_end_matches('\\').to_ascii_lowercase();
        if raw == pl
            || raw == format!(r"{}\desktop", pl)
            || raw == format!(r"{}\documents", pl)
            || raw == format!(r"{}\downloads", pl)
            || raw == format!(r"{}\onedrive", pl)
            || raw == format!(r"{}\appdata", pl)
            || raw == format!(r"{}\appdata\local", pl)
            || raw == format!(r"{}\appdata\roaming", pl)
        {
            return Err("Bloqueado por seguridad: no se puede incluir tu carpeta base de usuario ni AppData/Downloads/OneDrive raíz.".into());
        }
    }
    let rel = raw.get(3..).unwrap_or(&raw);
    if rel == "windows"
        || rel.starts_with("windows\\")
        || rel == "program files"
        || rel == "program files (x86)"
        || rel == "programdata"
        || rel == "users"
    {
        return Err("Bloqueado por seguridad: carpeta crítica del sistema Windows.".into());
    }
    Ok(())
}

/// Checks if `file_name` matches a semicolon-separated extension pattern like `"*.tmp;*.log"` or `"*"`.
pub fn matches_include_pattern(file_name: &str, pattern: &str) -> bool {
    let trimmed = pattern.trim();
    if trimmed.is_empty() || trimmed == "*" || trimmed == "*.*" {
        return true;
    }
    let low = file_name.to_ascii_lowercase();
    for tok in trimmed.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        let t = tok.to_ascii_lowercase();
        if t == "*" || t == "*.*" {
            return true;
        }
        if let Some(ext) = t.strip_prefix("*.") {
            if low.ends_with(&format!(".{}", ext)) {
                return true;
            }
        } else if low == t {
            return true;
        }
    }
    false
}
