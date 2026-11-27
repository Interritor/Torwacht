//! Torwacht-Kern: alles, was ohne Windows-Aufrufe auskommt.
//!
//! Der Dienst (`torwacht-dienst`) und die Oberfläche (`Torwacht.exe`) teilen sich hier das Datenmodell und das
//! Pipe-Protokoll. Die Entscheidungslogik (Nachfragen, Aufräumen, Hash-Schutz, Netzwerk-Profile, Regel-Wächter)
//! liegt ebenfalls hier, damit sie sich mit `cargo test` prüfen lässt, ohne die echte Firewall anzufassen.

pub mod changes;
pub mod cleanup;
pub mod dns;
pub mod events;
pub mod ipc;
pub mod l10n;
pub mod model;
pub mod netprofile;
pub mod paths;
pub mod prompt;
pub mod suspicion;
pub mod behavior;
pub mod blocklist;
pub mod geo;
pub mod stats;
pub mod trust;

pub use model::*;

/// Gruppe, unter der Torwacht seine Regeln in der Windows-Firewall ablegt.
pub const RULE_GROUP: &str = "Torwacht";
/// Torwacht-Nummer der Not-Aus-Regel (blockiert alles Ausgehende).
pub const LOCKDOWN_TW_ID: u64 = 0;
/// Name der Not-Aus-Regel.
pub const LOCKDOWN_NAME: &str = "Torwacht – Not-Aus (alles blockieren)";
/// Name der Pipe zwischen Oberfläche und Dienst.
pub const PIPE_NAME: &str = r"\\.\pipe\Torwacht";
/// Windows-Dienstname.
pub const SERVICE_NAME: &str = "Torwacht";
