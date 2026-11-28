//! Protokoll der Named Pipe `\\.\pipe\Torwacht`: eine JSON-Zeile Anfrage, eine JSON-Zeile Antwort pro Verbindung.
//!
//! Die Oberfläche reicht Anfragen unverändert weiter (`call` in der Tauri-App), deshalb ist das Format zugleich die
//! JavaScript-Schnittstelle: `{ "cmd": "setMode", "mode": "ask" }`.

use crate::model::*;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum Request {
    Status,
    SetMode { mode: Mode },
    Settings,
    SaveSettings { settings: Settings },

    Rules,
    AddRule { rule: NewRule },
    UpdateRule { id: String, rule: NewRule },
    SetRuleEnabled { id: String, enabled: bool },
    DeleteRules { ids: Vec<String> },

    Prompts,
    Decide { id: u64, decision: Decision },

    /// Protokoll ab `since`, neueste zuerst; mit `app` nur Einträge dieses Programms.
    Log {
        since: u64,
        limit: usize,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        app: Option<String>,
    },
    ClearLog,
    Notices { since: u64 },

    Connections,
    Traffic,
    AppInfo { path: String },
    /// Verdachts-Bewertung für mehrere Programme auf einmal (Regel-Liste, Übersicht).
    Suspicion { paths: Vec<String> },

    Changes,
    ResolveChange { id: u64, accept: bool },
    AcceptAllChanges,

    Cleanup,
    Snapshots,
    CreateSnapshot { label: String },
    RestoreSnapshot { id: String },
    DeleteSnapshot { id: String },
    ExportRules,
    ImportRules { json: String },

    /// Windows-Firewall-Audit („Filterplattform-Verbindung“) einschalten – Voraussetzung für Nachfragen.
    EnableAudit,
    /// Datei mit Microsoft Defender prüfen (nur melden, nichts löschen).
    DefenderScan { path: String },

    /// Zustand der Blocklisten.
    Blocklists,
    /// Blocklisten jetzt neu laden (läuft im Hintergrund; Fortschritt über `blocklists`).
    UpdateBlocklists,
    /// Steht diese Adresse auf einer Blockliste? Liefert den Listennamen oder `null`.
    CheckAddress { addr: String },

    /// Auswertung über `days` Tage; `offset` Tage zurückversetzt (0 = bis heute, 7 = die Woche davor).
    Report { days: u32, offset: u32 },
    /// Verhaltens-Auffälligkeiten, neueste zuerst.
    Findings,
    /// Auffälligkeit als erledigt markieren.
    DismissFinding { id: u64 },
    /// Für dieses Programm keine Verhaltens-Warnungen mehr (erledigt auch seine offenen Meldungen).
    IgnoreBehavior { app: String },
    /// Zustand der Länder-Datenbank.
    GeoStatus,
    /// Länder-Datenbank jetzt neu laden.
    UpdateGeo,
}

impl Request {
    /// Ändert die Anfrage etwas an der Firewall? (Für Protokoll/Schnappschüsse im Dienst.)
    pub fn is_write(&self) -> bool {
        !matches!(
            self,
            Request::Status
                | Request::Settings
                | Request::Rules
                | Request::Prompts
                | Request::Log { .. }
                | Request::Notices { .. }
                | Request::Connections
                | Request::Traffic
                | Request::AppInfo { .. }
                | Request::Suspicion { .. }
                | Request::Changes
                | Request::Cleanup
                | Request::Snapshots
                | Request::ExportRules
                | Request::DefenderScan { .. }
                | Request::Blocklists
                | Request::UpdateBlocklists
                | Request::CheckAddress { .. }
                | Request::Report { .. }
                | Request::Findings
                | Request::DismissFinding { .. }
                | Request::IgnoreBehavior { .. }
                | Request::GeoStatus
                | Request::UpdateGeo
        )
    }
}

/// Antwort: entweder `{"ok":true,"data":…}` oder `{"ok":false,"error":"…"}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct Response {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
    pub data: serde_json::Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl Response {
    pub fn ok<T: Serialize>(data: T) -> Self {
        match serde_json::to_value(data) {
            Ok(v) => Response { ok: true, data: v, error: None },
            Err(e) => Response::err(e.to_string()),
        }
    }
    pub fn err(msg: impl Into<String>) -> Self {
        Response { ok: false, data: serde_json::Value::Null, error: Some(msg.into()) }
    }
}

/// Höchstgröße einer Nachricht (Regel-Export kann groß werden).
pub const MAX_MESSAGE: usize = 32 * 1024 * 1024;

/// Nachricht als eine Zeile kodieren.
pub fn encode<T: Serialize>(v: &T) -> Vec<u8> {
    let mut s = serde_json::to_vec(v).unwrap_or_default();
    s.push(b'\n');
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_json_shape_matches_ui() {
        let r: Request = serde_json::from_str(r#"{"cmd":"setMode","mode":"lockdown"}"#).unwrap();
        assert_eq!(r, Request::SetMode { mode: Mode::Lockdown });
        let r: Request = serde_json::from_str(r#"{"cmd":"log","since":5,"limit":100}"#).unwrap();
        assert_eq!(r, Request::Log { since: 5, limit: 100, app: None });
        let r: Request = serde_json::from_str(r#"{"cmd":"log","since":0,"limit":50,"app":"C:\\a.exe"}"#).unwrap();
        assert_eq!(r, Request::Log { since: 0, limit: 50, app: Some(r"C:\a.exe".into()) });
        let r: Request = serde_json::from_str(
            r#"{"cmd":"decide","id":3,"decision":{"action":"block","duration":{"kind":"untilReboot"},"target":{"kind":"remote"}}}"#,
        )
        .unwrap();
        match r {
            Request::Decide { id, decision } => {
                assert_eq!(id, 3);
                assert_eq!(decision.action, Action::Block);
                assert_eq!(decision.duration, Duration::UntilReboot);
                assert_eq!(decision.target, Target::Remote);
            }
            _ => panic!(),
        }
        let r: Request = serde_json::from_str(r#"{"cmd":"setRuleEnabled","id":"ab","enabled":false}"#).unwrap();
        assert_eq!(r, Request::SetRuleEnabled { id: "ab".into(), enabled: false });
        assert!(r.is_write());
        assert!(!Request::Status.is_write());
    }

    #[test]
    fn response_shape() {
        let s = String::from_utf8(encode(&Response::ok(5))).unwrap();
        assert_eq!(s, "{\"ok\":true,\"data\":5}\n");
        let s = String::from_utf8(encode(&Response::err("kaputt"))).unwrap();
        assert_eq!(s, "{\"ok\":false,\"error\":\"kaputt\"}\n");
    }
}
