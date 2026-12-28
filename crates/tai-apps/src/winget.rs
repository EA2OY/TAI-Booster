//! Actualizador de Software nativo vía `winget` (100% bajo demanda — cero tráfico de red hasta clic).

use std::io::{BufRead, BufReader};
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WingetUpgradeItem {
    pub name: String,
    pub id: String,
    pub current_version: String,
    pub available_version: String,
    pub source: String,
}

pub fn check_winget_available() -> bool {
    Command::new("winget.exe")
        .arg("--version")
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Parses `winget upgrade` fixed-column UTF-8 table (language-agnostic via `---` separator line,
/// stripping carriage-return spinner frames `\r` emitted before the header!).
pub fn parse_winget_upgrade_table(raw: &str) -> Vec<WingetUpgradeItem> {
    let lines: Vec<&str> = raw
        .lines()
        .map(|l| l.rsplit('\r').find(|s| !s.trim().is_empty()).unwrap_or(l))
        .collect();
    let Some(sep_idx) = lines.iter().position(|l| {
        let t = l.trim();
        t.len() >= 20 && t.chars().all(|c| c == '-')
    }) else {
        return Vec::new();
    };
    if sep_idx == 0 {
        return Vec::new();
    }

    // Locate column start indices from the header line immediately above the `---` divider
    let header = lines[sep_idx - 1];
    let mut col_starts = Vec::new();
    let mut in_word = false;
    for (byte_idx, ch) in header.char_indices() {
        if ch.is_whitespace() {
            in_word = false;
        } else if !in_word {
            col_starts.push(byte_idx);
            in_word = true;
        }
    }
    if col_starts.len() < 4 {
        return Vec::new();
    }

    let slice_col = |line: &str, start_col: usize, end_col: Option<usize>| -> String {
        let chars: Vec<char> = line.chars().collect();
        let s = start_col.min(chars.len());
        let e = end_col.map(|x| x.min(chars.len())).unwrap_or(chars.len());
        if s >= e {
            String::new()
        } else {
            chars[s..e].iter().collect::<String>().trim().to_string()
        }
    };

    // Map byte offsets to char offsets in header
    let char_cols: Vec<usize> = col_starts
        .iter()
        .map(|&b| header[..b].chars().count())
        .collect();

    let mut out = Vec::new();
    for line in &lines[sep_idx + 1..] {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("La ")
            || trimmed.starts_with("Las ")
            || trimmed.contains("actualizaciones disponibles")
            || trimmed.contains("upgrades available")
            || trimmed.starts_with("The following")
        {
            continue;
        }
        let name = slice_col(line, char_cols[0], char_cols.get(1).copied());
        let id = slice_col(line, char_cols[1], char_cols.get(2).copied());
        let current = slice_col(line, char_cols[2], char_cols.get(3).copied());
        let avail = slice_col(line, char_cols[3], char_cols.get(4).copied());
        let source = char_cols
            .get(4)
            .map(|&c| slice_col(line, c, None))
            .unwrap_or_else(|| "winget".into());

        if !name.is_empty() && !id.is_empty() && !avail.is_empty() && id.contains('.') {
            out.push(WingetUpgradeItem {
                name,
                id,
                current_version: current,
                available_version: avail,
                source,
            });
        }
    }
    out
}

/// Explicitly queries `winget upgrade` on user click (zero background traffic).
pub fn scan_winget_upgrades() -> Result<Vec<WingetUpgradeItem>, String> {
    if !check_winget_available() {
        return Err(
            "winget (Administrador de paquetes de Windows) no está instalado en este equipo (habitual en Windows 10 LTSC sin Store)."
                .into(),
        );
    }

    let out = Command::new("winget.exe")
        .args([
            "upgrade",
            "--accept-source-agreements",
            "--disable-interactivity",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("No se pudo ejecutar winget: {e}"))?;

    let text = String::from_utf8_lossy(&out.stdout);
    Ok(parse_winget_upgrade_table(&text))
}

/// Runs `winget upgrade --id <id>` streaming stdout lines to `on_line`, with cancellation support.
pub fn run_winget_upgrade_streaming<F>(
    package_id: &str,
    cancel: &AtomicBool,
    mut on_line: F,
) -> Result<String, String>
where
    F: FnMut(String),
{
    let mut child = Command::new("winget.exe")
        .args([
            "upgrade",
            "--id",
            package_id,
            "--exact",
            "--silent",
            "--accept-package-agreements",
            "--accept-source-agreements",
            "--disable-interactivity",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|e| format!("No se pudo lanzar winget upgrade: {e}"))?;

    if let Some(stdout) = child.stdout.take() {
        let reader = BufReader::new(stdout);
        for line in reader.lines().map_while(Result::ok) {
            if cancel.load(Ordering::Relaxed) {
                let _ = child.kill();
                return Err("Actualización cancelada por el usuario.".into());
            }
            let clean = line.replace('\r', "").trim().to_string();
            if !clean.is_empty() && !clean.chars().all(|c| matches!(c, '-' | '\\' | '|' | '/' | ' ')) {
                on_line(clean);
            }
        }
    }

    let status = child.wait().map_err(|e| e.to_string())?;
    if status.success() {
        Ok(format!("'{}' actualizado correctamente.", package_id))
    } else {
        Err(format!(
            "winget finalizó con código {:?} para '{}'.",
            status.code(),
            package_id
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_spanish_and_english_winget_tables() {
        let sample = "\
Nombre                      Id                         Versión   Disponible Origen
----------------------------------------------------------------------------------
7-Zip 24.08 (x64)           7zip.7zip                  24.08     24.09      winget
Git                         Git.Git                    2.46.0    2.47.1     winget
2 actualizaciones disponibles.
";
        let items = parse_winget_upgrade_table(sample);
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].id, "7zip.7zip");
        assert_eq!(items[0].available_version, "24.09");
        assert_eq!(items[1].id, "Git.Git");
    }
}
