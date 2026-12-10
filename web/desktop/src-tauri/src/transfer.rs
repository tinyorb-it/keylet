//! The plain sentences of an import and an export (ADR 0011 section 7): what a file holds, what an
//! import added, what it left out, and what an export wrote or couldn't include. The same words
//! as the Mac's `Transfer.swift`; the core supplies the counts, this only phrases them.

use keylet_ffi as core;
use serde::Serialize;

/// How many of each kind a file holds or a transfer moved.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TransferCounts {
    pub logins: u32,
    /// Passkeys among the logins.
    pub passkeys: u32,
    pub notes: u32,
    pub cards: u32,
    pub identities: u32,
    pub ssh_keys: u32,
    pub collections: u32,
}

impl TransferCounts {
    /// Items of every kind (collections are not items).
    pub fn items(&self) -> u32 {
        self.logins + self.notes + self.cards + self.identities + self.ssh_keys
    }

    /// Items that are not logins.
    pub fn other_items(&self) -> u32 {
        self.notes + self.cards + self.identities + self.ssh_keys
    }

    /// "12 logins (2 with a passkey), 3 secure notes, 2 cards, 1 identity, 1 SSH key and 4
    /// collections"; "nothing" when empty.
    pub fn sentence(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        if self.logins > 0 {
            let mut t = if self.logins == 1 {
                "1 login".to_owned()
            } else {
                format!("{} logins", self.logins)
            };
            if self.passkeys == 1 {
                t.push_str(" (1 with a passkey)");
            } else if self.passkeys > 1 {
                t.push_str(&format!(" ({} with a passkey)", self.passkeys));
            }
            parts.push(t);
        }
        let mut add = |n: u32, one: &str, many: &str| {
            if n > 0 {
                parts.push(if n == 1 {
                    format!("1 {one}")
                } else {
                    format!("{n} {many}")
                });
            }
        };
        add(self.notes, "secure note", "secure notes");
        add(self.cards, "card", "cards");
        add(self.identities, "identity", "identities");
        add(self.ssh_keys, "SSH key", "SSH keys");
        add(self.collections, "collection", "collections");
        list(&parts)
    }
}

/// "nothing", "A", "A and B", "A, B and C".
pub fn list(parts: &[String]) -> String {
    match parts {
        [] => "nothing".to_owned(),
        [a] => a.clone(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

fn n(c: u32, one: &str, many: &str) -> String {
    if c == 1 {
        one.to_owned()
    } else {
        format!("{c} {many}")
    }
}

/// Plain sentences for what an import left out of the file.
pub fn skip_notes(s: &core::ImportSkipped) -> Vec<String> {
    let mut out = Vec::new();
    let was = |c: u32| if c == 1 { "wasn't" } else { "weren't" };
    if s.notes > 0 {
        out.push(format!(
            "{} {} imported. Keylet can't import notes from this kind of file.",
            n(s.notes, "1 secure note", "secure notes"),
            was(s.notes)
        ));
    }
    if s.cards > 0 {
        out.push(format!(
            "{} {} imported. Keylet can't import cards from this kind of file.",
            n(s.cards, "1 card", "cards"),
            was(s.cards)
        ));
    }
    if s.identities > 0 {
        out.push(format!(
            "{} {} imported. Keylet can't import identities from this kind of file.",
            n(s.identities, "1 identity", "identities"),
            was(s.identities)
        ));
    }
    if s.ssh_keys > 0 {
        out.push(format!(
            "{} {} imported. Keylet can't import SSH keys from this kind of file.",
            n(s.ssh_keys, "1 SSH key", "SSH keys"),
            was(s.ssh_keys)
        ));
    }
    if s.other_types > 0 {
        out.push(format!(
            "{} of a kind Keylet doesn't know {} imported.",
            n(s.other_types, "1 other item", "other items"),
            was(s.other_types)
        ));
    }
    if s.empty > 0 {
        out.push(format!(
            "{} {} skipped.",
            n(s.empty, "1 empty entry", "empty entries"),
            if s.empty == 1 { "was" } else { "were" }
        ));
    }
    if s.too_large > 0 {
        out.push(format!(
            "{} {} too large to import.",
            n(s.too_large, "1 entry", "entries"),
            if s.too_large == 1 { "was" } else { "were" }
        ));
    }
    if s.passkeys_unsupported > 0 {
        out.push(if s.passkeys_unsupported == 1 {
            "1 passkey couldn't be imported because its key wasn't usable. Its login was still imported.".to_owned()
        } else {
            format!("{} passkeys couldn't be imported because their keys weren't usable. Their logins were still imported.", s.passkeys_unsupported)
        });
    }
    if s.invalid > 0 {
        out.push(format!(
            "{} {} imported because {} details weren't usable (for example a card number or an SSH key).",
            n(s.invalid, "1 item", "items"),
            was(s.invalid),
            if s.invalid == 1 { "its" } else { "their" }
        ));
    }
    if s.fields_dropped > 0 {
        out.push(if s.fields_dropped == 1 {
            "1 value, such as a card expiry date, couldn't be read and was left empty.".to_owned()
        } else {
            format!(
                "{} values, such as card expiry dates, couldn't be read and were left empty.",
                s.fields_dropped
            )
        });
    }
    out
}

/// "Added 12 logins, 3 secure notes and 4 collections." Uses the file's per-kind counts when
/// every entry was added; otherwise says how many items came in without guessing which kinds.
pub fn added(r: &core::ImportResult, file: &TransferCounts) -> String {
    let mut counts = TransferCounts {
        logins: r.added,
        collections: r.collections_added,
        ..TransferCounts::default()
    };
    let others = r.other_items_added;
    if others == file.other_items() {
        counts.notes = file.notes;
        counts.cards = file.cards;
        counts.identities = file.identities;
        counts.ssh_keys = file.ssh_keys;
    } else if others > 0 {
        let head = if counts.items() == 0 && counts.collections == 0 {
            String::new()
        } else {
            format!("{} and ", counts.sentence())
        };
        return format!(
            "Added {head}{}.",
            if others == 1 {
                "1 other item".to_owned()
            } else {
                format!("{others} other items")
            }
        );
    }
    if counts.items() == 0 && r.collections_added == 0 {
        "Nothing new was added.".to_owned()
    } else {
        format!("Added {}.", counts.sentence())
    }
}

/// Lines for what an import didn't bring in: duplicates, refused entries, unnamed collections.
pub fn added_notes(r: &core::ImportResult) -> Vec<String> {
    let mut out = Vec::new();
    if r.duplicates_skipped > 0 {
        out.push(if r.duplicates_skipped == 1 {
            "1 login was already in your vault, so it wasn't added again.".to_owned()
        } else {
            format!(
                "{} logins were already in your vault, so they weren't added again.",
                r.duplicates_skipped
            )
        });
    }
    if r.invalid_skipped > 0 {
        out.push(if r.invalid_skipped == 1 {
            "1 item broke a rule of its kind (a note that is too long, for example), so it wasn't added.".to_owned()
        } else {
            format!("{} items broke a rule of their kind (a note that is too long, for example), so they weren't added.", r.invalid_skipped)
        });
    }
    if r.collections_skipped > 0 {
        out.push(if r.collections_skipped == 1 {
            "1 collection wasn't created (a vault holds 500), so its items came in without it.".to_owned()
        } else {
            format!("{} collections weren't created (a vault holds 500), so their items came in without them.", r.collections_skipped)
        });
    }
    out
}

/// What an export wrote: "Exported 12 logins (2 with a passkey), 3 secure notes and 4 collections."
pub fn exported(s: &core::ExportSummary) -> String {
    let c = TransferCounts {
        logins: s.logins,
        passkeys: s.passkeys,
        notes: s.notes,
        cards: s.cards,
        identities: s.identities,
        ssh_keys: s.ssh_keys,
        collections: s.collections,
    };
    if c.items() == 0 && c.collections == 0 {
        "Exported nothing.".to_owned()
    } else {
        format!("Exported {}.", c.sentence())
    }
}

/// One plain sentence for everything the format left out, or `None` when it left nothing out.
pub fn left_out(s: &core::ExportSummary) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    let mut add = |c: u32, one: &str, many: &str| {
        if c > 0 {
            parts.push(if c == 1 {
                format!("1 {one}")
            } else {
                format!("{c} {many}")
            });
        }
    };
    add(
        s.items_left_out,
        "item the format can't hold (cards, identities and SSH keys don't fit in CSV)",
        "items the format can't hold (cards, identities and SSH keys don't fit in CSV)",
    );
    add(
        s.memberships_left_out,
        "collection membership (Bitwarden keeps one folder per item)",
        "collection memberships (Bitwarden keeps one folder per item)",
    );
    add(
        s.passkeys_left_out,
        "passkey (CSV can't hold passkeys)",
        "passkeys (CSV can't hold passkeys)",
    );
    add(
        s.unknown_fields_left_out,
        "item with fields this version of Keylet doesn't know",
        "items with fields this version of Keylet doesn't know",
    );
    add(
        s.trashed_left_out,
        "item or collection in the Trash",
        "items and collections in the Trash",
    );
    if parts.is_empty() {
        None
    } else {
        Some(format!("Left out: {}.", list(&parts)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn summary() -> core::ExportSummary {
        core::ExportSummary {
            logins: 12,
            passkeys: 2,
            passkeys_left_out: 0,
            notes: 3,
            cards: 0,
            identities: 1,
            ssh_keys: 0,
            collections: 4,
            items_left_out: 0,
            memberships_left_out: 0,
            unknown_fields_left_out: 0,
            trashed_left_out: 0,
        }
    }

    #[test]
    fn counts_read_like_the_mac() {
        let c = TransferCounts {
            logins: 12,
            passkeys: 2,
            notes: 3,
            cards: 2,
            identities: 1,
            ssh_keys: 1,
            collections: 4,
        };
        assert_eq!(
            c.sentence(),
            "12 logins (2 with a passkey), 3 secure notes, 2 cards, 1 identity, 1 SSH key and 4 collections"
        );
        assert_eq!(TransferCounts::default().sentence(), "nothing");
        assert_eq!(
            TransferCounts {
                logins: 1,
                ..Default::default()
            }
            .sentence(),
            "1 login"
        );
        assert_eq!((c.items(), c.other_items()), (19, 7));
    }

    #[test]
    fn an_export_says_what_it_wrote_and_what_it_left_out() {
        assert_eq!(
            exported(&summary()),
            "Exported 12 logins (2 with a passkey), 3 secure notes, 1 identity and 4 collections."
        );
        assert_eq!(left_out(&summary()), None);
        let mut s = summary();
        s.items_left_out = 2;
        s.memberships_left_out = 3;
        s.passkeys_left_out = 1;
        assert_eq!(
            left_out(&s).unwrap(),
            "Left out: 2 items the format can't hold (cards, identities and SSH keys don't fit in CSV), 3 collection memberships (Bitwarden keeps one folder per item) and 1 passkey (CSV can't hold passkeys)."
        );
        let empty = core::ExportSummary {
            logins: 0,
            passkeys: 0,
            notes: 0,
            identities: 0,
            collections: 0,
            ..summary()
        };
        assert_eq!(exported(&empty), "Exported nothing.");
    }

    #[test]
    fn an_import_says_what_came_in() {
        let file = TransferCounts {
            logins: 12,
            notes: 3,
            collections: 4,
            ..Default::default()
        };
        let r = core::ImportResult {
            added: 12,
            passkeys_already_present: 0,
            duplicates_skipped: 1,
            other_items_added: 3,
            collections_added: 4,
            collections_skipped: 0,
            invalid_skipped: 0,
        };
        assert_eq!(
            added(&r, &file),
            "Added 12 logins, 3 secure notes and 4 collections."
        );
        assert_eq!(
            added_notes(&r),
            vec!["1 login was already in your vault, so it wasn't added again."]
        );
        let partial = core::ImportResult {
            other_items_added: 2,
            invalid_skipped: 1,
            ..r
        };
        assert_eq!(
            added(&partial, &file),
            "Added 12 logins and 4 collections and 2 other items."
        );
        let none = core::ImportResult {
            added: 0,
            other_items_added: 0,
            collections_added: 0,
            duplicates_skipped: 0,
            ..r
        };
        assert_eq!(
            added(&none, &TransferCounts::default()),
            "Nothing new was added."
        );
    }

    #[test]
    fn skipped_entries_have_plain_notes() {
        let s = core::ImportSkipped {
            notes: 2,
            cards: 1,
            identities: 0,
            ssh_keys: 0,
            other_types: 0,
            empty: 1,
            too_large: 0,
            passkeys_unsupported: 0,
            invalid: 1,
            fields_dropped: 3,
        };
        let lines = skip_notes(&s);
        assert_eq!(
            lines[0],
            "2 secure notes weren't imported. Keylet can't import notes from this kind of file."
        );
        assert_eq!(
            lines[1],
            "1 card wasn't imported. Keylet can't import cards from this kind of file."
        );
        assert_eq!(lines[2], "1 empty entry was skipped.");
        assert!(lines[3].starts_with("1 item wasn't imported because its details weren't usable"));
        assert_eq!(
            lines[4],
            "3 values, such as card expiry dates, couldn't be read and were left empty."
        );
    }
}
