//! Remembering what was approved. An MCP server or an instruction file is usually read once,
//! when it is added, and can change later without anyone looking. A pin file holds a SHA-256
//! of each, so a later run can say what is different. It holds no text and no secrets.

use crate::{Finding, Severity};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;

/// What a pin is about -> its SHA-256.
pub type Pins = BTreeMap<String, String>;

pub fn hash(text: &str) -> String {
    Sha256::digest(text.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

const HEADER: &str =
    "# agentscan pins: sha256, then what it is of. Made by agentscan --pin FILE --save-pin";

pub fn save(path: &Path, pins: &Pins) -> Result<(), String> {
    let mut s = format!("{HEADER}\n");
    for (k, h) in pins {
        s.push_str(&format!("{h} {k}\n"));
    }
    std::fs::write(path, s).map_err(|e| format!("cannot write {}: {e}", path.display()))
}

/// Reads a pin file. One that is missing or damaged is an error: it would otherwise look as if
/// nothing had changed.
pub fn load(path: &Path) -> Result<Pins, String> {
    let text = std::fs::read_to_string(path).map_err(|e| {
        format!(
            "cannot read the pin file {} ({e}); make it with --save-pin",
            path.display()
        )
    })?;
    let mut pins = Pins::new();
    for (n, line) in text.lines().enumerate() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let ok = line.split_once(' ').filter(|(h, k)| {
            h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()) && !k.is_empty()
        });
        let Some((h, k)) = ok else {
            return Err(format!("{}: line {} is not a pin", path.display(), n + 1));
        };
        pins.insert(k.to_string(), h.to_string());
    }
    Ok(pins)
}

/// What differs from the pins.
pub fn compare(pinned: &Pins, now: &Pins) -> Vec<Finding> {
    let mut v = Vec::new();
    for (k, h) in now {
        let (kind, detail) = match pinned.get(k) {
            Some(old) if old == h => continue,
            Some(_) => (
                "pin-changed",
                "is not what you pinned: read it again before you trust it",
            ),
            None => (
                "pin-new",
                "was not there when you pinned: read it before you trust it",
            ),
        };
        // a further change to the same thing is a new finding
        v.push(Finding::new(Severity::Medium, kind, k.clone(), detail).distinguished_by(h.clone()));
    }
    for k in pinned.keys().filter(|k| !now.contains_key(*k)) {
        v.push(Finding::new(
            Severity::Info,
            "pin-gone",
            k.clone(),
            "was pinned and is not there any more",
        ));
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pins(v: &[(&str, &str)]) -> Pins {
        v.iter().map(|(k, t)| (k.to_string(), hash(t))).collect()
    }

    #[test]
    fn sha256_of_a_known_text() {
        assert_eq!(
            hash("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn changes_additions_and_removals() {
        let old = pins(&[("a", "1"), ("b", "2"), ("c", "3")]);
        let now = pins(&[("a", "1"), ("b", "changed"), ("d", "4")]);
        let got: Vec<_> = compare(&old, &now)
            .iter()
            .map(|f| (f.kind, f.subject.clone()))
            .collect();
        assert_eq!(
            got,
            [
                ("pin-changed", "b".into()),
                ("pin-new", "d".into()),
                ("pin-gone", "c".into())
            ]
        );
        assert_eq!(compare(&old, &old), []);
    }

    #[test]
    fn a_pin_file_round_trip_and_a_damaged_one() {
        let p = std::env::temp_dir().join(format!("agentscan-pin-{}", std::process::id()));
        let a = pins(&[("mcp .mcp.json#my server", "1"), ("file CLAUDE.md", "2")]);
        save(&p, &a).unwrap();
        assert_eq!(load(&p).unwrap(), a);
        std::fs::write(&p, "oops\n").unwrap();
        assert!(load(&p).unwrap_err().contains("line 1"));
        std::fs::remove_file(&p).unwrap();
        assert!(load(&p).is_err());
    }
}
