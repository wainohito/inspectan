//! Per-user settings (~/.config/inspectan/settings.json), shared with inspectan-gui.
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(default)]
pub struct Settings {
    /// The user accepted that AppArmor / SELinux is off: stop reporting it.
    pub ack_mac: bool,
    /// Seconds the OK result stays on screen before the agent exits.
    pub ok_seconds: u32,
    /// auto | sni | xembed | dockapp | notify
    pub indicator: String,
    /// Last report the user has been shown.
    pub seen_report: String,
    /// Written by the GUI; kept here so a save from the agent does not drop it.
    #[serde(flatten)]
    pub other: serde_json::Map<String, serde_json::Value>,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            ack_mac: false,
            ok_seconds: 5,
            indicator: "auto".into(),
            seen_report: String::new(),
            other: Default::default(),
        }
    }
}

pub fn path() -> PathBuf {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .unwrap_or_else(|| PathBuf::from("/tmp"));
    base.join("inspectan").join("settings.json")
}

pub fn load() -> Settings {
    std::fs::read(path())
        .ok()
        .and_then(|d| serde_json::from_slice(&d).ok())
        .unwrap_or_default()
}

pub fn save(s: &Settings) {
    let p = path();
    if let Some(d) = p.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    if let Ok(data) = serde_json::to_vec_pretty(s) {
        let tmp = p.with_extension("json.tmp");
        if std::fs::write(&tmp, data).is_ok() {
            let _ = std::fs::rename(tmp, &p);
        }
    }
}
