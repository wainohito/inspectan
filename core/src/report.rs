use crate::clamav::ClamSummary;
use crate::mac::MacStatus;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Warning,
    Critical,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Finding {
    pub id: String,
    pub severity: Severity,
    pub kind: String,
    pub title: String,
    pub path: Option<String>,
    pub package: Option<String>,
    pub detail: String,
    pub signature: Option<String>,
    pub hash: Option<String>,
    pub actions: Vec<String>,
    #[serde(default)]
    pub status: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Stats {
    pub roots: u64,
    pub files: u64,
    pub unchanged: u64,
    pub examined: u64,
    pub hashed_bytes: u64,
    pub pkg_updated: u64,
    pub newly_tracked: u64,
    pub auto_accepted: u64,
    pub meta_only: u64,
    pub deleted: u64,
    pub unreadable: u64,
    pub shell_files: u64,
    pub phase_ms: Vec<(String, i64)>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Report {
    pub id: String,
    pub kind: String,
    pub origin: String,
    pub requested_by: Option<u32>,
    pub host: String,
    pub started_at: i64,
    pub finished_at: i64,
    pub elapsed_ms: i64,
    pub started_at_text: String,
    pub finished_at_text: String,
    pub elapsed_text: String,
    /// ok / problems / error / cancelled
    pub result: String,
    pub error: Option<String>,
    pub stats: Stats,
    pub mac: MacStatus,
    pub clamav: ClamSummary,
    pub findings: Vec<Finding>,
    pub unowned_initial: Vec<String>,
    pub roots: Vec<String>,
}

impl Report {
    pub fn problem_count(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity >= Severity::Warning && f.status.is_none())
            .count()
    }
}
