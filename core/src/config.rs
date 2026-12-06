use anyhow::{Context, Result};
use globset::{Glob, GlobBuilder, GlobMatcher, GlobSet, GlobSetBuilder};
use serde::Deserialize;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

pub const DEFAULT_TOML: &str = include_str!("../../data/config.toml");

pub fn config_path() -> PathBuf {
    std::env::var_os("INSPECTAN_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/etc/inspectan/config.toml"))
}

#[derive(Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    All,
    Executables,
}

impl Default for Mode {
    fn default() -> Self {
        Mode::Executables
    }
}

fn yes() -> bool {
    true
}

#[derive(Deserialize, Clone, Debug)]
pub struct RootCfg {
    pub path: String,
    #[serde(default = "yes")]
    pub recursive: bool,
    #[serde(default)]
    pub mode: Mode,
}

#[derive(Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Policy {
    Review,
    AcceptIfClean,
}

#[derive(Deserialize, Clone, Debug)]
pub struct PolicyCfg {
    pub path: String,
    pub unowned: Policy,
}

#[derive(Deserialize, Clone, Debug)]
pub struct ShellCfg {
    pub system: Vec<String>,
    pub user: Vec<String>,
    pub min_uid: u32,
    pub include_root: bool,
}

#[derive(Deserialize, Clone, Debug)]
pub struct ClamCfg {
    pub prefer_clamd: bool,
    pub max_filesize: String,
    pub max_scansize: String,
}

#[derive(Deserialize, Clone, Debug)]
pub struct Config {
    pub hash_threads: usize,
    pub ldconf: bool,
    #[serde(rename = "root")]
    pub roots: Vec<RootCfg>,
    pub include: Vec<String>,
    pub exclude: Vec<String>,
    #[serde(rename = "policy")]
    pub policies: Vec<PolicyCfg>,
    pub shell: ShellCfg,
    pub clamav: ClamCfg,
}

impl Config {
    /// Built-in defaults overlaid key-by-key with the system config file.
    pub fn load() -> Result<Config> {
        let mut base: toml::Table = DEFAULT_TOML.parse().context("built-in config")?;
        let path = config_path();
        if let Ok(text) = std::fs::read_to_string(&path) {
            let user: toml::Table = text
                .parse()
                .with_context(|| format!("{} の解析に失敗", path.display()))?;
            for (k, v) in user {
                match (base.get_mut(&k), v) {
                    (Some(toml::Value::Table(b)), toml::Value::Table(u)) => {
                        for (k2, v2) in u {
                            b.insert(k2, v2);
                        }
                    }
                    (_, v) => {
                        base.insert(k, v);
                    }
                }
            }
        }
        let cfg: Config = toml::Value::Table(base)
            .try_into()
            .context("設定の型が不正です")?;
        Ok(cfg)
    }
}

fn glob(p: &str) -> Result<Glob> {
    Ok(GlobBuilder::new(p).literal_separator(true).build()?)
}

/// Compiled path matchers.
pub struct Matchers {
    include: GlobSet,
    exclude: GlobSet,
    policies: Vec<(GlobMatcher, Policy)>,
}

impl Matchers {
    pub fn new(cfg: &Config) -> Result<Matchers> {
        let mut inc = GlobSetBuilder::new();
        for p in &cfg.include {
            inc.add(Glob::new(p)?);
        }
        let mut exc = GlobSetBuilder::new();
        for p in &cfg.exclude {
            exc.add(glob(p)?);
        }
        let mut policies = Vec::new();
        for p in &cfg.policies {
            policies.push((glob(&p.path)?.compile_matcher(), p.unowned));
        }
        Ok(Matchers {
            include: inc.build()?,
            exclude: exc.build()?,
            policies,
        })
    }

    pub fn include_name(&self, name: &OsStr) -> bool {
        self.include.is_match(Path::new(name))
    }

    pub fn excluded(&self, path: &Path) -> bool {
        !self.exclude.is_empty() && self.exclude.is_match(path)
    }

    pub fn policy(&self, path: &Path) -> Policy {
        for (m, p) in &self.policies {
            if m.is_match(path) {
                return *p;
            }
        }
        Policy::Review
    }
}
