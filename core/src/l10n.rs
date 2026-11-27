//! Sprache der Texte, die Dienst und Oberflächen-Prozess selbst erzeugen (Benachrichtigungen, Fehlermeldungen,
//! Regelnamen, Infobereich-Menü). Die HTML-Oberfläche übersetzt sich selbst (`ui/i18n.js`).
//!
//! Die Sprache gilt prozessweit: Der Dienst setzt sie aus den Einstellungen, die Oberfläche ebenso. Texte stehen
//! im Code direkt nebeneinander:
//!
//! ```ignore
//! tx!("Regel „{name}“ gelöscht", "Rule “{name}” deleted")
//! t("Lernmodus", "Learning")
//! ```

use std::sync::atomic::{AtomicBool, Ordering};

static ENGLISH: AtomicBool = AtomicBool::new(false);

/// Einstellung (`auto`, `de`, `en`) → Englisch? Bei `auto` entscheidet die Systemsprache.
pub fn wants_english(setting: &str, system_is_german: bool) -> bool {
    match setting {
        "de" => false,
        "en" => true,
        _ => !system_is_german,
    }
}

/// Sprache für diesen Prozess festlegen.
pub fn set_english(on: bool) {
    ENGLISH.store(on, Ordering::Relaxed);
}

pub fn english() -> bool {
    ENGLISH.load(Ordering::Relaxed)
}

/// Fester Text in der aktuellen Sprache.
pub fn t(de: &'static str, en: &'static str) -> &'static str {
    if english() { en } else { de }
}

/// Wie `format!`, mit deutscher und englischer Vorlage.
#[macro_export]
macro_rules! tx {
    ($de:literal, $en:literal $(,)?) => {
        if $crate::l10n::english() { format!($en) } else { format!($de) }
    };
    ($de:literal, $en:literal, $($arg:tt)+) => {
        if $crate::l10n::english() { format!($en, $($arg)+) } else { format!($de, $($arg)+) }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setting() {
        assert!(!wants_english("de", false));
        assert!(wants_english("en", true));
        assert!(!wants_english("auto", true));
        assert!(wants_english("auto", false));
        assert!(!wants_english("", true));
    }
}
