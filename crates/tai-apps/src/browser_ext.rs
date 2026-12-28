//! Visor offline multi-perfil de Extensiones de Navegadores (Chrome, Edge, Brave, Vivaldi, Opera, Firefox).
//! 100% solo lectura sobre los perfiles (jamás altera JSONs con firma HMAC de Chromium).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserExtensionInfo {
    pub browser: String,
    pub profile: String,
    pub name: String,
    pub version: String,
    pub ext_id: String,
    pub folder_path: String,
    pub permissions_summary: String,
}

fn resolve_i18n_msg(ver_dir: &Path, raw_name: &str) -> String {
    let Some(inner) = raw_name
        .strip_prefix("__MSG_")
        .and_then(|s| s.strip_suffix("__"))
    else {
        return raw_name.to_string();
    };
    let locales_dir = ver_dir.join("_locales");
    for lang in ["es", "es_419", "en", "en_US", "en_GB"] {
        let msg_file = locales_dir.join(lang).join("messages.json");
        if let Ok(txt) = std::fs::read_to_string(&msg_file) {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&txt) {
                if let Some(obj) = val.as_object() {
                    for (k, v) in obj {
                        if k.eq_ignore_ascii_case(inner) {
                            if let Some(m) = v.get("message").and_then(|x| x.as_str()) {
                                if !m.trim().is_empty() {
                                    return m.trim().to_string();
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    raw_name.to_string()
}

fn scan_chromium_profile(browser: &str, profile_name: &str, prof_dir: &Path, out: &mut Vec<BrowserExtensionInfo>) {
    let ext_root = prof_dir.join("Extensions");
    let Ok(rd) = std::fs::read_dir(&ext_root) else {
        return;
    };
    for e in rd.flatten() {
        let ext_dir = e.path();
        if !ext_dir.is_dir() {
            continue;
        }
        let ext_id = e.file_name().to_string_lossy().to_string();
        if ext_id.eq_ignore_ascii_case("Temp") {
            continue;
        }
        // Pick latest version folder inside Extensions/<id>/
        let mut ver_dirs: Vec<PathBuf> = std::fs::read_dir(&ext_dir)
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .map(|x| x.path())
            .filter(|p| p.is_dir())
            .collect();
        ver_dirs.sort();
        let Some(latest) = ver_dirs.pop() else {
            continue;
        };
        let manifest_path = latest.join("manifest.json");
        let Ok(txt) = std::fs::read_to_string(&manifest_path) else {
            continue;
        };
        let Ok(val) = serde_json::from_str::<serde_json::Value>(&txt) else {
            continue;
        };
        let raw_name = val.get("name").and_then(|v| v.as_str()).unwrap_or(&ext_id);
        let name = resolve_i18n_msg(&latest, raw_name);
        let version = val
            .get("version")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();

        let perms: Vec<String> = val
            .get("permissions")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|p| p.as_str().map(String::from))
                    .take(5)
                    .collect()
            })
            .unwrap_or_default();

        out.push(BrowserExtensionInfo {
            browser: browser.to_string(),
            profile: profile_name.to_string(),
            name,
            version,
            ext_id,
            folder_path: ext_dir.to_string_lossy().to_string(),
            permissions_summary: if perms.is_empty() {
                "Básicos".into()
            } else {
                perms.join(", ")
            },
        });
    }
}

fn scan_firefox_profiles(browser: &str, profiles_root: &Path, out: &mut Vec<BrowserExtensionInfo>) {
    let Ok(rd) = std::fs::read_dir(profiles_root) else {
        return;
    };
    for e in rd.flatten() {
        let pdir = e.path();
        if !pdir.is_dir() {
            continue;
        }
        let prof_name = e.file_name().to_string_lossy().to_string();
        let ext_json = pdir.join("extensions.json");
        let Ok(txt) = std::fs::read_to_string(&ext_json) else {
            continue;
        };
        let Ok(val) = serde_json::from_str::<serde_json::Value>(&txt) else {
            continue;
        };
        let Some(addons) = val.get("addons").and_then(|v| v.as_array()) else {
            continue;
        };
        for a in addons {
            let atype = a.get("type").and_then(|v| v.as_str()).unwrap_or("");
            let loc = a.get("location").and_then(|v| v.as_str()).unwrap_or("");
            if atype != "extension" || loc == "app-builtin" || loc == "app-system-defaults" {
                continue;
            }
            let id = a.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let name = a
                .get("defaultLocale")
                .and_then(|l| l.get("name"))
                .and_then(|v| v.as_str())
                .unwrap_or(&id)
                .to_string();
            let version = a
                .get("version")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let path = a
                .get("path")
                .and_then(|v| v.as_str())
                .map(String::from)
                .unwrap_or_else(|| pdir.join("extensions").to_string_lossy().to_string());

            out.push(BrowserExtensionInfo {
                browser: browser.to_string(),
                profile: prof_name.clone(),
                name,
                version,
                ext_id: id,
                folder_path: path,
                permissions_summary: "Firefox Add-on".into(),
            });
        }
    }
}

/// Scans installed extensions across Chrome, Edge, Brave, Vivaldi, Opera, Firefox and LibreWolf.
pub fn scan_browser_extensions() -> Vec<BrowserExtensionInfo> {
    let mut out = Vec::new();
    let local_app = std::env::var("LOCALAPPDATA").ok().map(PathBuf::from);
    let roaming_app = std::env::var("APPDATA").ok().map(PathBuf::from);

    if let Some(ref la) = local_app {
        let chromium = [
            ("Chrome", la.join(r"Google\Chrome\User Data")),
            ("Edge", la.join(r"Microsoft\Edge\User Data")),
            ("Brave", la.join(r"BraveSoftware\Brave-Browser\User Data")),
            ("Vivaldi", la.join(r"Vivaldi\User Data")),
        ];
        for (bname, root) in chromium {
            if let Ok(rd) = std::fs::read_dir(&root) {
                for e in rd.flatten() {
                    let p = e.path();
                    if p.is_dir() && p.join("Extensions").is_dir() {
                        let pname = e.file_name().to_string_lossy().to_string();
                        scan_chromium_profile(bname, &pname, &p, &mut out);
                    }
                }
            }
        }
    }
    if let Some(ref ra) = roaming_app {
        for (bname, dir) in [
            ("Opera", ra.join(r"Opera Software\Opera Stable")),
            ("Opera GX", ra.join(r"Opera Software\Opera GX Stable")),
        ] {
            if dir.join("Extensions").is_dir() {
                scan_chromium_profile(bname, "Default", &dir, &mut out);
            }
        }
        scan_firefox_profiles("Firefox", &ra.join(r"Mozilla\Firefox\Profiles"), &mut out);
        scan_firefox_profiles("LibreWolf", &ra.join(r"LibreWolf\Profiles"), &mut out);
    }

    out.sort_by(|a, b| {
        a.browser
            .cmp(&b.browser)
            .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
    });
    out
}
