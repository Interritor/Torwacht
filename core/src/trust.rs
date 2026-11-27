//! Hash-Schutz: Hat sich ein erlaubtes Programm verändert, und ist das harmlos (Update desselben Herausgebers)?

use crate::model::{Fingerprint, Signature};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeVerdict {
    /// Datei unverändert.
    Same,
    /// Verändert, aber gültig signiert vom selben Herausgeber – still übernehmen.
    TrustedUpdate,
    /// Verändert und nicht vertrauenswürdig nachweisbar – Regeln aussetzen und nachfragen.
    Suspicious,
}

/// Muss der (teure) Hash überhaupt neu berechnet werden? Größe oder Änderungszeit weichen ab.
pub fn needs_rehash(known: &Fingerprint, size: u64, modified: i64) -> bool {
    known.sha256.is_empty() || known.size != size || known.modified != modified
}

pub fn judge(old: &Fingerprint, new: &Fingerprint, accept_signed_updates: bool) -> ChangeVerdict {
    if old.sha256.eq_ignore_ascii_case(&new.sha256) {
        return ChangeVerdict::Same;
    }
    if accept_signed_updates && same_publisher(&old.signature, &new.signature) {
        return ChangeVerdict::TrustedUpdate;
    }
    ChangeVerdict::Suspicious
}

/// Beide Fassungen gültig signiert und derselbe Herausgeber.
fn same_publisher(a: &Signature, b: &Signature) -> bool {
    match (&a.signer, &b.signer) {
        (Some(x), Some(y)) => a.valid && b.valid && x.trim().eq_ignore_ascii_case(y.trim()),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fp(hash: &str, signer: Option<&str>, valid: bool) -> Fingerprint {
        Fingerprint {
            sha256: hash.into(),
            size: 10,
            modified: 1,
            signature: Signature { valid, signer: signer.map(Into::into), catalog: false, status: 0 },
        }
    }

    #[test]
    fn verdicts() {
        let old = fp("AA", Some("Mozilla Corporation"), true);
        assert_eq!(judge(&old, &fp("aa", None, false), true), ChangeVerdict::Same);
        assert_eq!(judge(&old, &fp("BB", Some("Mozilla Corporation"), true), true), ChangeVerdict::TrustedUpdate);
        assert_eq!(judge(&old, &fp("BB", Some("Mozilla Corporation"), true), false), ChangeVerdict::Suspicious);
        assert_eq!(judge(&old, &fp("BB", Some("Andere GmbH"), true), true), ChangeVerdict::Suspicious);
        assert_eq!(judge(&old, &fp("BB", Some("Mozilla Corporation"), false), true), ChangeVerdict::Suspicious);
        assert_eq!(judge(&fp("AA", None, false), &fp("BB", None, false), true), ChangeVerdict::Suspicious);
    }

    #[test]
    fn rehash_only_when_needed() {
        let k = fp("AA", None, false);
        assert!(!needs_rehash(&k, 10, 1));
        assert!(needs_rehash(&k, 11, 1));
        assert!(needs_rehash(&k, 10, 2));
        assert!(needs_rehash(&Fingerprint::default(), 0, 0));
    }
}
