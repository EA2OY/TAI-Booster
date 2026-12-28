use crate::cleaner::Profile;
use crate::process::AppGroup;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotableCategory {
    RemoteAndDev,
    MediaAndHomeServer,
    AudioAndPeripherals,
    MonitoringAndFps,
    Communication,
}

impl NotableCategory {
    pub fn label(self) -> &'static str {
        match self {
            NotableCategory::RemoteAndDev => "Acceso Remoto / VPN / Dev",
            NotableCategory::MediaAndHomeServer => "Media Server / Video / *arr",
            NotableCategory::AudioAndPeripherals => "Audio y Periféricos",
            NotableCategory::MonitoringAndFps => "Monitorización / FPS",
            NotableCategory::Communication => "Comunicación",
        }
    }

    pub fn is_communication(self) -> bool {
        matches!(self, NotableCategory::Communication)
    }
}

struct NotableSuiteRule {
    id: &'static str,
    label: &'static str,
    category: NotableCategory,
    /// Executable names or prefixes (lowercased). Ends with `*` for prefix matching.
    exe_patterns: &'static [&'static str],
    /// Associated Windows SCM service names to skip stopping if the user chooses to keep this suite.
    service_names: &'static [&'static str],
}

const NOTABLE_SUITES: &[NotableSuiteRule] = &[
    // === REMOTE ACCESS, VPN, PHONE LINK & DEV ===
    NotableSuiteRule {
        id: "tailscale",
        label: "Tailscale VPN",
        category: NotableCategory::RemoteAndDev,
        exe_patterns: &["tailscaled.exe", "tailscale-ipn.exe", "tailscale.exe"],
        service_names: &["Tailscale"],
    },
    NotableSuiteRule {
        id: "anydesk",
        label: "AnyDesk (Acceso Remoto)",
        category: NotableCategory::RemoteAndDev,
        exe_patterns: &["anydesk.exe"],
        service_names: &["AnyDesk"],
    },
    NotableSuiteRule {
        id: "teamviewer",
        label: "TeamViewer (Acceso Remoto)",
        category: NotableCategory::RemoteAndDev,
        exe_patterns: &[
            "teamviewer.exe",
            "teamviewer_service.exe",
            "tv_w32.exe",
            "tv_x64.exe",
        ],
        service_names: &["TeamViewer"],
    },
    NotableSuiteRule {
        id: "chrome_rd",
        label: "Chrome Remote Desktop",
        category: NotableCategory::RemoteAndDev,
        exe_patterns: &["remoting_host.exe", "remoting_network.exe", "remoting_desktop.exe"],
        service_names: &["chromoting"],
    },
    NotableSuiteRule {
        id: "rustdesk",
        label: "RustDesk (Acceso Remoto)",
        category: NotableCategory::RemoteAndDev,
        exe_patterns: &["rustdesk.exe"],
        service_names: &["RustDesk"],
    },
    NotableSuiteRule {
        id: "parsec",
        label: "Parsec / Sunshine / Moonlight",
        category: NotableCategory::RemoteAndDev,
        exe_patterns: &["parsecd.exe", "pservice.exe", "sunshine.exe", "moonlight.exe"],
        service_names: &["Parsec", "SunshineService"],
    },
    NotableSuiteRule {
        id: "docker",
        label: "Docker Desktop / Contenedores",
        category: NotableCategory::RemoteAndDev,
        exe_patterns: &[
            "docker desktop.exe",
            "com.docker.backend.exe",
            "com.docker.service",
            "dockerd.exe",
            "vpnkit.exe",
            "vmmem",
            "vmmemwsl",
        ],
        service_names: &["com.docker.service", "docker"],
    },
    NotableSuiteRule {
        id: "phonelink",
        label: "Enlace Móvil (Phone Link)",
        category: NotableCategory::RemoteAndDev,
        exe_patterns: &["phoneexperiencehost.exe", "yourphone.exe"],
        service_names: &[],
    },
    NotableSuiteRule {
        id: "spacedesk",
        label: "spacedesk (Pantalla remota)",
        category: NotableCategory::RemoteAndDev,
        exe_patterns: &["spacedeskservice.exe", "spacedesktray.exe"],
        service_names: &["spacedeskService"],
    },
    NotableSuiteRule {
        id: "vpn_opensource",
        label: "WireGuard / OpenVPN / ZeroTier / NetBird / Amnezia / SoftEther",
        category: NotableCategory::RemoteAndDev,
        exe_patterns: &[
            "wireguard.exe",
            "openvpn*",
            "ovpnconnector.exe",
            "zerotier*",
            "netbird*",
            "nebula.exe",
            "amneziavpn*",
            "amneziawg*",
            "vpnclient*",
            "vpncmgr*",
            "outline*",
        ],
        service_names: &[
            "WireGuardManager",
            "WireGuardTunnel$*",
            "OpenVPNService",
            "OpenVPNServiceInteractive",
            "OVPNConnectorService",
            "ZeroTierOneService",
            "NetBird",
            "Nebula",
            "AmneziaVPN-service",
            "AmneziaWGTunnel*",
            "SEVPNCLIENT",
            "OutlineService",
        ],
    },
    NotableSuiteRule {
        id: "mullvad_ivpn",
        label: "Mullvad VPN / IVPN / Mozilla VPN",
        category: NotableCategory::RemoteAndDev,
        exe_patterns: &["mullvad*", "ivpn*", "mozillavpn.exe"],
        service_names: &["MullvadVPN", "IVPN Service", "MozillaVPN"],
    },
    NotableSuiteRule {
        id: "protonvpn",
        label: "Proton VPN",
        category: NotableCategory::RemoteAndDev,
        exe_patterns: &["protonvpn*"],
        service_names: &["ProtonVPN Service", "ProtonVPN WireGuard", "ProtonVPNCallout"],
    },
    NotableSuiteRule {
        id: "nordvpn",
        label: "NordVPN",
        category: NotableCategory::RemoteAndDev,
        exe_patterns: &["nordvpn*", "nordsec*"],
        service_names: &["nordvpn-service"],
    },
    NotableSuiteRule {
        id: "surfshark",
        label: "Surfshark VPN",
        category: NotableCategory::RemoteAndDev,
        exe_patterns: &["surfshark*"],
        service_names: &["Surfshark Service"],
    },
    NotableSuiteRule {
        id: "expressvpn",
        label: "ExpressVPN",
        category: NotableCategory::RemoteAndDev,
        exe_patterns: &["expressvpn*"],
        service_names: &["ExpressVPNService", "ExpressVPNAgent"],
    },
    NotableSuiteRule {
        id: "pia_windscribe_cyberghost",
        label: "PIA / Windscribe / CyberGhost / AdGuard VPN",
        category: NotableCategory::RemoteAndDev,
        exe_patterns: &[
            "pia-client.exe",
            "pia-service.exe",
            "pia-daemon.exe",
            "pia-wgservice.exe",
            "windscribe*",
            "cyberghost*",
            "adguardvpn*",
            "bdvpn*",
            "ksde.exe",
            "ksdeui.exe",
        ],
        service_names: &[
            "PrivateInternetAccessService",
            "WindscribeService",
            "CyberGhostService",
            "CG8Service",
            "AdGuardVPNService",
        ],
    },
    NotableSuiteRule {
        id: "cloudflare_warp",
        label: "Cloudflare WARP (1.1.1.1)",
        category: NotableCategory::RemoteAndDev,
        exe_patterns: &["cloudflare warp*", "warp-svc.exe", "warp-taskbar.exe"],
        service_names: &["CloudflareWARP"],
    },
    NotableSuiteRule {
        id: "gaming_lan_vpn",
        label: "Radmin VPN / Hamachi / ExitLag / GearUP (Gaming/LAN)",
        category: NotableCategory::RemoteAndDev,
        exe_patterns: &[
            "radminvpn*",
            "rvpn*",
            "hamachi-2*",
            "exitlag*",
            "gearup*",
            "noping*",
        ],
        service_names: &["RvControlSvc", "Hamachi2Svc", "ExitLagService"],
    },
    NotableSuiteRule {
        id: "corp_vpn",
        label: "VPN Corporativa (Cisco / FortiClient / GlobalProtect / Pulse)",
        category: NotableCategory::RemoteAndDev,
        exe_patterns: &[
            "vpnui.exe",
            "vpnagent.exe",
            "csc_ui.exe",
            "forticlient*",
            "fortitray.exe",
            "fortisslvpndaemon.exe",
            "pangpa.exe",
            "pangps.exe",
            "trac.exe",
            "trgui.exe",
            "pulsesecureservice.exe",
            "dsaccessservice.exe",
        ],
        service_names: &[
            "vpnagent",
            "PanGPS",
            "TracSrvWrapper",
            "PulseSecureService",
        ],
    },
    // === MEDIA SERVERS, VIDEO TRANSCODING (TDARR/FFMPEG), *ARR SUITE & HOME LAB ===
    NotableSuiteRule {
        id: "tdarr_ffmpeg",
        label: "Tdarr / FFmpeg / HandBrake / FileFlows (Codificación Vídeo)",
        category: NotableCategory::MediaAndHomeServer,
        exe_patterns: &[
            "tdarr*",
            "tdar_*",
            "ffmpeg.exe",
            "ffprobe.exe",
            "handbrake*",
            "fileflows*",
            "unmanic*",
        ],
        service_names: &["TdarrServer", "TdarrNode", "FileFlows", "FileFlowsNode"],
    },
    NotableSuiteRule {
        id: "jellyfin",
        label: "Jellyfin Media Server",
        category: NotableCategory::MediaAndHomeServer,
        exe_patterns: &["jellyfin*"],
        service_names: &["JellyfinServer"],
    },
    NotableSuiteRule {
        id: "plex",
        label: "Plex Media Server / Transcoder",
        category: NotableCategory::MediaAndHomeServer,
        exe_patterns: &["plex*"],
        service_names: &["PlexUpdateService", "PlexMediaServer"],
    },
    NotableSuiteRule {
        id: "emby_kodi_stremio",
        label: "Emby Server / Kodi / Stremio",
        category: NotableCategory::MediaAndHomeServer,
        exe_patterns: &["emby*", "kodi.exe", "stremio*"],
        service_names: &["Emby"],
    },
    NotableSuiteRule {
        id: "arr_suite",
        label: "Suite *arr (Sonarr / Radarr / Prowlarr / Lidarr / Bazarr / Jackett)",
        category: NotableCategory::MediaAndHomeServer,
        exe_patterns: &[
            "sonarr*",
            "radarr*",
            "lidarr*",
            "readarr*",
            "prowlarr*",
            "bazarr*",
            "whisparr*",
            "jackett*",
        ],
        service_names: &[
            "Sonarr",
            "Radarr",
            "Lidarr",
            "Readarr",
            "Prowlarr",
            "Bazarr",
            "Jackett",
        ],
    },
    NotableSuiteRule {
        id: "downloaders_sync",
        label: "qBittorrent / SABnzbd / NZBGet / Transmission / Syncthing",
        category: NotableCategory::MediaAndHomeServer,
        exe_patterns: &[
            "qbittorrent*",
            "transmission*",
            "deluge*",
            "sabnzbd*",
            "nzbget*",
            "jdownloader*",
            "syncthing*",
        ],
        service_names: &["SABnzbd", "NZBGet", "qBittorrent", "Syncthing"],
    },
    NotableSuiteRule {
        id: "obs_streaming",
        label: "OBS Studio / Streamlabs (Grabación / Streaming)",
        category: NotableCategory::MediaAndHomeServer,
        exe_patterns: &["obs64.exe", "obs32.exe", "obs-ffmpeg-mux.exe", "streamlabs*"],
        service_names: &[],
    },
    // === AUDIO, HEADSETS & PERIPHERALS ===
    NotableSuiteRule {
        id: "steelseries",
        label: "SteelSeries GG / Sonar (Audio)",
        category: NotableCategory::AudioAndPeripherals,
        exe_patterns: &["steelseries*"],
        service_names: &["SteelSeriesUpdateService"],
    },
    NotableSuiteRule {
        id: "voicemeeter",
        label: "VoiceMeeter / Equalizer APO",
        category: NotableCategory::AudioAndPeripherals,
        exe_patterns: &["voicemeeter*", "peace.exe", "equalizerapo*"],
        service_names: &[],
    },
    NotableSuiteRule {
        id: "razer",
        label: "Razer Synapse / THX Audio",
        category: NotableCategory::AudioAndPeripherals,
        exe_patterns: &["razer*", "rz*", "game_manager_service*"],
        service_names: &["Razer Synapse Service", "Razer Game Manager Service 3"],
    },
    NotableSuiteRule {
        id: "logitech",
        label: "Logitech G HUB / Options+",
        category: NotableCategory::AudioAndPeripherals,
        exe_patterns: &["lghub*", "logioptionsplus*", "logi_lamparray*"],
        service_names: &["LGHUBUpdaterService", "LogiOptionsPlusUpdaterService"],
    },
    NotableSuiteRule {
        id: "corsair",
        label: "Corsair iCUE (Audio / Periféricos)",
        category: NotableCategory::AudioAndPeripherals,
        exe_patterns: &["icue.exe", "corsair*"],
        service_names: &["CorsairService", "CorsairLLAService"],
    },
    NotableSuiteRule {
        id: "hyperx_elgato",
        label: "Elgato Wave Link / Stream Deck / HyperX",
        category: NotableCategory::AudioAndPeripherals,
        exe_patterns: &["wavelink*", "streamdeck*", "ngenuity*"],
        service_names: &[],
    },
    NotableSuiteRule {
        id: "nvidia_broadcast",
        label: "NVIDIA Broadcast / Krisp / Sonar / Nahimic",
        category: NotableCategory::AudioAndPeripherals,
        exe_patterns: &[
            "nvidia broadcast*",
            "krisp.exe",
            "nahimic*",
            "sonicstudio*",
            "dtsapo*",
            "dolby*",
            "creative*",
            "sbconnect*",
        ],
        service_names: &["NahimicService"],
    },
    // === RESOURCE MONITORING, FPS & FAN CONTROL ===
    NotableSuiteRule {
        id: "afterburner_rtss",
        label: "MSI Afterburner / RivaTuner (FPS)",
        category: NotableCategory::MonitoringAndFps,
        exe_patterns: &["msiafterburner.exe", "rtss.exe", "rtsshooksloader*"],
        service_names: &[],
    },
    NotableSuiteRule {
        id: "hwinfo",
        label: "HWiNFO / HWMonitor / GPU-Z / CPU-Z",
        category: NotableCategory::MonitoringAndFps,
        exe_patterns: &["hwinfo*", "hwmonitor*", "gpu-z*", "cpuz*", "core temp*"],
        service_names: &[],
    },
    NotableSuiteRule {
        id: "capframex",
        label: "CapFrameX / PresentMon / FPS Monitor",
        category: NotableCategory::MonitoringAndFps,
        exe_patterns: &["capframex*", "presentmon*", "fpsmon*", "fraps.exe", "mangohud*"],
        service_names: &[],
    },
    NotableSuiteRule {
        id: "fancontrol_cam",
        label: "FanControl / NZXT CAM / LibreHardwareMonitor",
        category: NotableCategory::MonitoringAndFps,
        exe_patterns: &[
            "fancontrol.exe",
            "nzxt cam*",
            "librehardwaremonitor*",
            "openhardwaremonitor*",
            "argusmonitor*",
            "aida64*",
        ],
        service_names: &[],
    },
    NotableSuiteRule {
        id: "thermal_undervolt",
        label: "ThrottleStop / Intel XTU / G-Helper / Control Térmico OEM (OMEN/Legion)",
        category: NotableCategory::MonitoringAndFps,
        exe_patterns: &[
            "throttlestop.exe",
            "xtu*",
            "ghelper.exe",
            "omen*",
            "legiontoolkit*",
            "lenovolegiontoolkit*",
            "armourycrate*",
            "ryzenmaster*",
        ],
        service_names: &["XTU3SERVICE"],
    },
    // === COMMUNICATION APPS (ZONE 2) ===
    NotableSuiteRule {
        id: "discord",
        label: "Discord / Vesktop",
        category: NotableCategory::Communication,
        exe_patterns: &["discord.exe", "discordptb.exe", "discordcanary.exe", "vesktop.exe"],
        service_names: &[],
    },
    NotableSuiteRule {
        id: "telegram",
        label: "Telegram / Unigram / AyuGram",
        category: NotableCategory::Communication,
        exe_patterns: &["telegram.exe", "unigram.exe", "ayugram.exe"],
        service_names: &[],
    },
    NotableSuiteRule {
        id: "whatsapp",
        label: "WhatsApp Desktop",
        category: NotableCategory::Communication,
        exe_patterns: &["whatsapp.exe", "whatsapp.root.exe"],
        service_names: &[],
    },
    NotableSuiteRule {
        id: "teams_slack",
        label: "Microsoft Teams / Slack",
        category: NotableCategory::Communication,
        exe_patterns: &["ms-teams.exe", "teams.exe", "slack.exe"],
        service_names: &[],
    },
    NotableSuiteRule {
        id: "teamspeak_mumble",
        label: "TeamSpeak / Mumble / Guilded",
        category: NotableCategory::Communication,
        exe_patterns: &[
            "ts3client*",
            "ts5client*",
            "teamspeak*",
            "mumble.exe",
            "guilded.exe",
        ],
        service_names: &[],
    },
    NotableSuiteRule {
        id: "signal_element_zoom",
        label: "Signal / Element / Zoom / Skype / Viber / Beeper",
        category: NotableCategory::Communication,
        exe_patterns: &[
            "signal.exe",
            "element.exe",
            "zoom.exe",
            "skype.exe",
            "viber.exe",
            "beeper.exe",
        ],
        service_names: &[],
    },
];

#[derive(Debug, Clone)]
pub struct NotableItem {
    pub id: String,
    pub label: String,
    pub category: NotableCategory,
    pub exe_names: Vec<String>,
    pub service_names: Vec<String>,
    pub ram_bytes: u64,
    pub vram_bytes: u64,
    pub process_count: usize,
    /// Default recommendation: keep = true so user doesn't accidentally drop remote access / headset audio / FPS HUD.
    pub keep: bool,
}

fn matches_pattern(exe_lower: &str, pattern: &str) -> bool {
    if let Some(prefix) = pattern.strip_suffix('*') {
        exe_lower.starts_with(prefix)
    } else {
        exe_lower == pattern
    }
}

/// Scans currently running app groups that WOULD be closed by Max Release and groups
/// recognized remote/VPN/dev, audio/peripheral, monitoring/FPS, and communication suites
/// so the user can confirm which ones to keep open before executing Max Release.
/// Suites whose ID is in `auto_close_ids` (saved via "Recordar preferencias") are skipped
/// from prompting and closed automatically.
pub fn detect_running_notable(
    groups: &[AppGroup],
    profile: Profile,
    auto_close_ids: &[String],
) -> Vec<NotableItem> {
    let mut found: Vec<NotableItem> = Vec::new();

    for rule in NOTABLE_SUITES {
        if auto_close_ids.iter().any(|id| id == rule.id) {
            continue;
        }
        let mut exe_names = Vec::new();
        let mut ram_bytes = 0u64;
        let mut vram_bytes = 0u64;
        let mut process_count = 0usize;

        for g in groups {
            if !g.will_be_closed(profile) {
                continue;
            }
            let lower = g.exe_name.to_ascii_lowercase();
            if rule.exe_patterns.iter().any(|p| matches_pattern(&lower, p)) {
                exe_names.push(g.exe_name.clone());
                ram_bytes += g.total_ram_bytes;
                vram_bytes += g.total_vram_bytes;
                process_count += g.pids.len();
            }
        }

        if !exe_names.is_empty() {
            found.push(NotableItem {
                id: rule.id.to_string(),
                label: rule.label.to_string(),
                category: rule.category,
                exe_names,
                service_names: rule.service_names.iter().map(|s| s.to_string()).collect(),
                ram_bytes,
                vram_bytes,
                process_count,
                keep: true,
            });
        }
    }

    found
}

/// Returns lowercased Windows SCM service names associated with any executable
/// currently present in `user_whitelist`, so whitelisted remote/VPN/audio tools
/// are never stopped by `PAUSABLE_SERVICES` on subsequent runs.
pub fn services_for_whitelisted_exes(user_whitelist: &[String]) -> std::collections::HashSet<String> {
    let mut skip = std::collections::HashSet::new();
    for rule in NOTABLE_SUITES {
        let matched = user_whitelist.iter().any(|w| {
            let wl = w.to_ascii_lowercase();
            rule.exe_patterns.iter().any(|p| matches_pattern(&wl, p))
        });
        if matched {
            for &svc in rule.service_names {
                skip.insert(svc.to_ascii_lowercase());
            }
        }
    }
    skip
}

/// Returns `(keep_exes, skip_services)` for all currently running Zone 1 essential suites
/// (Remote/VPN/Media/Audio/Thermal/Monitoring) so normal daily "Optimizar Ahora" never drops
/// Tailscale, AnyDesk, SteelSeries, Tdarr, or ThrottleStop unexpectedly.
pub fn safe_daily_zone1_exclusions(
    groups: &[AppGroup],
    profile: Profile,
) -> (
    std::collections::HashSet<String>,
    std::collections::HashSet<String>,
) {
    let mut keep_exes = std::collections::HashSet::new();
    let mut skip_svcs = std::collections::HashSet::new();
    for item in detect_running_notable(groups, profile, &[]) {
        if !item.category.is_communication() {
            for exe in item.exe_names {
                keep_exes.insert(exe.to_ascii_lowercase());
            }
            for svc in item.service_names {
                skip_svcs.insert(svc.to_ascii_lowercase());
            }
        }
    }
    (keep_exes, skip_svcs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process::ProtectionReason;

    #[test]
    fn groups_notable_suites_correctly() {
        let groups = vec![
            AppGroup {
                display_name: "SteelSeriesGG".into(),
                exe_name: "SteelSeriesGG.exe".into(),
                exe_path: Some("C:\\Program Files\\SteelSeries\\GG\\SteelSeriesGG.exe".into()),
                session_id: 1,
                has_visible_window: true,
                pids: vec![101, 102],
                total_ram_bytes: 120 * 1024 * 1024,
                total_vram_bytes: 15 * 1024 * 1024,
                protection: ProtectionReason::None,
                is_user_whitelisted: false,
            },
            AppGroup {
                display_name: "Tailscaled".into(),
                exe_name: "tailscaled.exe".into(),
                exe_path: Some("C:\\Program Files\\Tailscale\\tailscaled.exe".into()),
                session_id: 0,
                has_visible_window: false,
                pids: vec![201],
                total_ram_bytes: 90 * 1024 * 1024,
                total_vram_bytes: 0,
                protection: ProtectionReason::None,
                is_user_whitelisted: false,
            },
            AppGroup {
                display_name: "RTSS".into(),
                exe_name: "RTSS.exe".into(),
                exe_path: Some("C:\\Program Files (x86)\\RivaTuner\\RTSS.exe".into()),
                session_id: 1,
                has_visible_window: true,
                pids: vec![301],
                total_ram_bytes: 30 * 1024 * 1024,
                total_vram_bytes: 10 * 1024 * 1024,
                protection: ProtectionReason::None,
                is_user_whitelisted: false,
            },
            AppGroup {
                display_name: "Tdar_ffmpeg".into(),
                exe_name: "tdar_ffmpeg.exe".into(),
                exe_path: Some("C:\\Tdarr\\tdar_ffmpeg.exe".into()),
                session_id: 0,
                has_visible_window: false,
                pids: vec![401],
                total_ram_bytes: 250 * 1024 * 1024,
                total_vram_bytes: 180 * 1024 * 1024,
                protection: ProtectionReason::None,
                is_user_whitelisted: false,
            },
        ];

        let detected = detect_running_notable(&groups, Profile::AiLocal, &[]);
        assert_eq!(detected.len(), 4);
        assert!(detected.iter().any(|d| d.id == "steelseries" && d.category == NotableCategory::AudioAndPeripherals));
        assert!(detected.iter().any(|d| d.id == "tailscale" && d.category == NotableCategory::RemoteAndDev));
        assert!(detected.iter().any(|d| d.id == "afterburner_rtss" && d.category == NotableCategory::MonitoringAndFps));
        assert!(detected.iter().any(|d| d.id == "tdarr_ffmpeg" && d.category == NotableCategory::MediaAndHomeServer));
    }
}
