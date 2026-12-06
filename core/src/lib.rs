//! Inspectan core: baseline-driven tamper detection for Debian.
pub mod baseline;
pub mod clamav;
pub mod config;
pub mod dpkg;
pub mod hash;
pub mod mac;
pub mod quarantine;
pub mod report;
pub mod scan;
pub mod serve;
pub mod shellcfg;
pub mod state;
pub mod targets;
pub mod util;
pub mod walk;
