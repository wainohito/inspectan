use serde::{Deserialize, Serialize};
use std::fs;

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct MacStatus {
    /// enabled / disabled / absent
    pub apparmor: String,
    pub apparmor_profiles: Option<u32>,
    /// enforcing / permissive / disabled / absent
    pub selinux: String,
}

impl MacStatus {
    pub fn protected(&self) -> bool {
        (self.apparmor == "enabled" && self.apparmor_profiles.map_or(true, |n| n > 0))
            || self.selinux == "enforcing"
    }

    pub fn summary(&self) -> String {
        let aa = match self.apparmor.as_str() {
            "enabled" => match self.apparmor_profiles {
                Some(n) => format!("AppArmor: 有効 (プロファイル {} 件)", n),
                None => "AppArmor: 有効".to_string(),
            },
            "disabled" => "AppArmor: 無効".to_string(),
            _ => "AppArmor: なし".to_string(),
        };
        let se = match self.selinux.as_str() {
            "enforcing" => "SELinux: enforcing",
            "permissive" => "SELinux: permissive",
            "disabled" => "SELinux: 無効",
            _ => "SELinux: なし",
        };
        format!("{} / {}", aa, se)
    }
}

pub fn check() -> MacStatus {
    let apparmor = match fs::read_to_string("/sys/module/apparmor/parameters/enabled") {
        Ok(s) if s.trim().starts_with('Y') => "enabled",
        Ok(_) => "disabled",
        Err(_) => "absent",
    }
    .to_string();
    let apparmor_profiles = if apparmor == "enabled" {
        fs::read_to_string("/sys/kernel/security/apparmor/profiles")
            .ok()
            .map(|s| s.lines().filter(|l| !l.trim().is_empty()).count() as u32)
    } else {
        None
    };
    let selinux = match fs::read_to_string("/sys/fs/selinux/enforce") {
        Ok(s) if s.trim() == "1" => "enforcing".to_string(),
        Ok(_) => "permissive".to_string(),
        Err(_) => {
            if std::path::Path::new("/etc/selinux/config").exists() {
                "disabled".to_string()
            } else {
                "absent".to_string()
            }
        }
    };
    MacStatus {
        apparmor,
        apparmor_profiles,
        selinux,
    }
}
