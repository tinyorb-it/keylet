//! Secure notes, cards, identities, SSH keys and collections as the page sees them (ADR 0011).
//! Like every DTO here, none carries a secret: a card number, a security code, an identity's
//! national id, passport or licence number and an SSH private key stay in Rust. The page gets a
//! `has…` flag, and the explicit reveal and copy paths (`reveal_field`, `copy_field`,
//! `ssh_private_copy`) do the rest. Collections cross as their item ids (hex), never as field ids
//! (ADR 0011 review S6).

use crate::dto::{ItemDetail, ItemKind, ItemSummary};
use keylet_ffi as core;
use serde::{Deserialize, Serialize};

/// The facts of a card the detail shows. The number and the security code are only flags.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CardView {
    pub holder: String,
    /// The brand that was typed or imported; empty when it is worked out from the number.
    pub brand: String,
    /// The brand to show: the stored one, else the one the number's first digits say.
    pub brand_shown: String,
    pub last_four: String,
    pub expiry_month: Option<u8>,
    pub expiry_year: Option<u16>,
    pub has_number: bool,
    pub has_code: bool,
}

/// An identity's facts. The three ID numbers are only flags.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IdentityView {
    pub name_title: String,
    pub first_name: String,
    pub middle_name: String,
    pub last_name: String,
    pub address1: String,
    pub address2: String,
    pub address3: String,
    pub city: String,
    pub region: String,
    pub postal_code: String,
    pub country: String,
    pub email: String,
    pub phone: String,
    pub company: String,
    pub username: String,
    pub has_national_id: bool,
    pub has_passport: bool,
    pub has_license: bool,
}

/// The public side of an SSH key. The private key has no field here, on purpose.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SshView {
    pub key_type: String,
    pub public_key: String,
    pub fingerprint: String,
    pub comment: String,
}

fn subtitle_of_card(c: &core::CardRecord) -> String {
    if c.last_four.is_empty() {
        c.brand_shown.clone()
    } else if c.brand_shown.is_empty() {
        format!("\u{2022}\u{2022}\u{2022}\u{2022} {}", c.last_four)
    } else {
        format!(
            "{} \u{2022}\u{2022}\u{2022}\u{2022} {}",
            c.brand_shown, c.last_four
        )
    }
}

fn subtitle_of_identity(i: &core::IdentityRecord) -> String {
    let name = [&i.first_name, &i.middle_name, &i.last_name]
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    if name.is_empty() {
        i.email.clone()
    } else {
        name
    }
}

#[allow(clippy::too_many_arguments)]
fn summary(
    id: &str,
    title: &str,
    subtitle: String,
    kind: ItemKind,
    favorite: bool,
    modified_ms: i64,
    trashed: bool,
    collections: &[String],
) -> ItemSummary {
    ItemSummary {
        id: id.to_owned(),
        title: title.to_owned(),
        subtitle,
        kind,
        has_totp: false,
        has_passkey: false,
        favorite,
        updated_at: modified_ms,
        host: None,
        collections: collections.to_vec(),
        trashed,
    }
}

impl ItemDetail {
    fn bare(summary: ItemSummary, notes: &str) -> Self {
        Self {
            summary,
            username: String::new(),
            urls: Vec::new(),
            notes: notes.to_owned(),
            has_password: false,
            card: None,
            identity: None,
            ssh: None,
        }
    }

    /// A secure note: the body travels as `notes`.
    pub fn from_note(n: &core::NoteRecord) -> Self {
        let first = n.body.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
        Self::bare(
            summary(
                &n.id,
                &n.title,
                first.chars().take(120).collect(),
                ItemKind::Note,
                n.favorite,
                n.modified_ms,
                n.trashed_ms.is_some(),
                &n.collections,
            ),
            &n.body,
        )
    }

    pub fn from_card(c: &core::CardRecord) -> Self {
        let mut d = Self::bare(
            summary(
                &c.id,
                &c.title,
                subtitle_of_card(c),
                ItemKind::Card,
                c.favorite,
                c.modified_ms,
                c.trashed_ms.is_some(),
                &c.collections,
            ),
            &c.notes,
        );
        d.card = Some(CardView {
            holder: c.holder.clone(),
            brand: c.brand.clone(),
            brand_shown: c.brand_shown.clone(),
            last_four: c.last_four.clone(),
            expiry_month: c.expiry_month,
            expiry_year: c.expiry_year,
            has_number: !c.number.is_empty(),
            has_code: !c.code.is_empty(),
        });
        d
    }

    pub fn from_identity(i: &core::IdentityRecord) -> Self {
        let mut d = Self::bare(
            summary(
                &i.id,
                &i.title,
                subtitle_of_identity(i),
                ItemKind::Identity,
                i.favorite,
                i.modified_ms,
                i.trashed_ms.is_some(),
                &i.collections,
            ),
            &i.notes,
        );
        d.identity = Some(IdentityView {
            name_title: i.name_title.clone(),
            first_name: i.first_name.clone(),
            middle_name: i.middle_name.clone(),
            last_name: i.last_name.clone(),
            address1: i.address1.clone(),
            address2: i.address2.clone(),
            address3: i.address3.clone(),
            city: i.city.clone(),
            region: i.region.clone(),
            postal_code: i.postal_code.clone(),
            country: i.country.clone(),
            email: i.email.clone(),
            phone: i.phone.clone(),
            company: i.company.clone(),
            username: i.username.clone(),
            has_national_id: !i.national_id.is_empty(),
            has_passport: !i.passport.is_empty(),
            has_license: !i.license.is_empty(),
        });
        d
    }

    pub fn from_ssh(k: &core::SshKeyRecord) -> Self {
        let sub = match (k.key_type.is_empty(), k.fingerprint.is_empty()) {
            (false, false) => format!("{} \u{b7} {}", k.key_type, k.fingerprint),
            (false, true) => k.key_type.clone(),
            _ => k.fingerprint.clone(),
        };
        let mut d = Self::bare(
            summary(
                &k.id,
                &k.title,
                sub,
                ItemKind::SshKey,
                k.favorite,
                k.modified_ms,
                k.trashed_ms.is_some(),
                &k.collections,
            ),
            &k.notes,
        );
        d.ssh = Some(SshView {
            key_type: k.key_type.clone(),
            public_key: k.public_key.clone(),
            fingerprint: k.fingerprint.clone(),
            comment: k.comment.clone(),
        });
        d
    }
}

// ---------------------------------------------------------------- drafts
/// What an editor sends for a non-login item. An omitted text field is "keep" when updating and
/// empty when adding; a secret field (`number`, `code`, `nationalId`, `passport`, `license`)
/// sent as "" is cleared. The two card expiry fields are always taken as sent (null = unknown).
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
#[allow(clippy::large_enum_variant)] // deserialized once per save; boxing buys nothing
pub enum OtherDraft {
    Note(NoteDraft),
    Card(CardDraft),
    Identity(IdentityDraft),
    SshKey(SshDraft),
}

impl std::fmt::Debug for OtherDraft {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OtherDraft { [redacted] }")
    }
}

impl OtherDraft {
    pub fn kind(&self) -> ItemKind {
        match self {
            Self::Note(_) => ItemKind::Note,
            Self::Card(_) => ItemKind::Card,
            Self::Identity(_) => ItemKind::Identity,
            Self::SshKey(_) => ItemKind::SshKey,
        }
    }
}

fn keep(new: Option<String>, old: Option<&str>) -> String {
    new.unwrap_or_else(|| old.unwrap_or("").to_owned())
}

fn trim_keep(new: Option<String>, old: Option<&str>) -> String {
    match new {
        Some(s) => s.trim().to_owned(),
        None => old.unwrap_or("").to_owned(),
    }
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct NoteDraft {
    pub title: String,
    pub body: Option<String>,
    pub favorite: Option<bool>,
}

impl NoteDraft {
    pub fn into_input(self, base: Option<&core::NoteRecord>) -> core::NoteInput {
        core::NoteInput {
            title: self.title.trim().to_owned(),
            body: keep(self.body, base.map(|b| b.body.as_str())),
            favorite: self
                .favorite
                .unwrap_or_else(|| base.is_some_and(|b| b.favorite)),
        }
    }
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct CardDraft {
    pub title: String,
    pub holder: Option<String>,
    pub brand: Option<String>,
    pub number: Option<String>,
    pub expiry_month: Option<u8>,
    pub expiry_year: Option<u16>,
    pub code: Option<String>,
    pub notes: Option<String>,
    pub favorite: Option<bool>,
}

impl CardDraft {
    pub fn into_input(self, base: Option<&core::CardRecord>) -> core::CardInput {
        core::CardInput {
            title: self.title.trim().to_owned(),
            holder: trim_keep(self.holder, base.map(|b| b.holder.as_str())),
            brand: trim_keep(self.brand, base.map(|b| b.brand.as_str())),
            number: keep(self.number, base.map(|b| b.number.as_str())),
            expiry_month: self.expiry_month,
            expiry_year: self.expiry_year,
            code: keep(self.code, base.map(|b| b.code.as_str())),
            notes: keep(self.notes, base.map(|b| b.notes.as_str())),
            favorite: self
                .favorite
                .unwrap_or_else(|| base.is_some_and(|b| b.favorite)),
        }
    }
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct IdentityDraft {
    pub title: String,
    pub name_title: Option<String>,
    pub first_name: Option<String>,
    pub middle_name: Option<String>,
    pub last_name: Option<String>,
    pub address1: Option<String>,
    pub address2: Option<String>,
    pub address3: Option<String>,
    pub city: Option<String>,
    pub region: Option<String>,
    pub postal_code: Option<String>,
    pub country: Option<String>,
    pub email: Option<String>,
    pub phone: Option<String>,
    pub company: Option<String>,
    pub username: Option<String>,
    pub national_id: Option<String>,
    pub passport: Option<String>,
    pub license: Option<String>,
    pub notes: Option<String>,
    pub favorite: Option<bool>,
}

impl IdentityDraft {
    pub fn into_input(self, base: Option<&core::IdentityRecord>) -> core::IdentityInput {
        let b = base;
        core::IdentityInput {
            title: self.title.trim().to_owned(),
            name_title: trim_keep(self.name_title, b.map(|x| x.name_title.as_str())),
            first_name: trim_keep(self.first_name, b.map(|x| x.first_name.as_str())),
            middle_name: trim_keep(self.middle_name, b.map(|x| x.middle_name.as_str())),
            last_name: trim_keep(self.last_name, b.map(|x| x.last_name.as_str())),
            address1: trim_keep(self.address1, b.map(|x| x.address1.as_str())),
            address2: trim_keep(self.address2, b.map(|x| x.address2.as_str())),
            address3: trim_keep(self.address3, b.map(|x| x.address3.as_str())),
            city: trim_keep(self.city, b.map(|x| x.city.as_str())),
            region: trim_keep(self.region, b.map(|x| x.region.as_str())),
            postal_code: trim_keep(self.postal_code, b.map(|x| x.postal_code.as_str())),
            country: trim_keep(self.country, b.map(|x| x.country.as_str())),
            email: trim_keep(self.email, b.map(|x| x.email.as_str())),
            phone: trim_keep(self.phone, b.map(|x| x.phone.as_str())),
            company: trim_keep(self.company, b.map(|x| x.company.as_str())),
            username: trim_keep(self.username, b.map(|x| x.username.as_str())),
            national_id: keep(self.national_id, b.map(|x| x.national_id.as_str())),
            passport: keep(self.passport, b.map(|x| x.passport.as_str())),
            license: keep(self.license, b.map(|x| x.license.as_str())),
            notes: keep(self.notes, b.map(|x| x.notes.as_str())),
            favorite: self
                .favorite
                .unwrap_or_else(|| b.is_some_and(|x| x.favorite)),
        }
    }
}

/// What can change on an SSH key: the key itself never does (import a new one instead).
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct SshDraft {
    pub title: String,
    pub notes: Option<String>,
    pub favorite: Option<bool>,
    pub comment: Option<String>,
}

// ---------------------------------------------------------------- collections
/// One collection of the sidebar.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CollectionInfo {
    /// The collection's item id (hex).
    pub id: String,
    pub name: String,
    /// An icon key of the fixed Keylet set; the page maps it to a drawing.
    pub icon: String,
    /// A colour key of the fixed Keylet set.
    pub color: String,
    /// Live items in it.
    pub item_count: u32,
    pub trashed: bool,
}

impl CollectionInfo {
    pub fn from_core(c: &core::CollectionRecord) -> Self {
        Self {
            id: c.id.clone(),
            name: c.name.clone(),
            icon: c.icon.clone(),
            color: c.color.clone(),
            item_count: c.item_count,
            trashed: c.trashed_ms.is_some(),
        }
    }
}

/// What the sidebar counts: every kind, the Codes view and the Trash (items and collections).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Counts {
    pub all: u32,
    pub login: u32,
    pub note: u32,
    pub card: u32,
    pub identity: u32,
    pub ssh_key: u32,
    pub codes: u32,
    pub trash: u32,
}

/// The sidebar in one answer: the counts and the collections in order (trashed ones flagged).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Scopes {
    pub counts: Counts,
    pub collections: Vec<CollectionInfo>,
}

/// The one-time notice that other devices may not show the new kinds yet (ADR 0011 section 7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NewTypesNotice {
    pub title: String,
    pub message: String,
}

impl NewTypesNotice {
    pub const TITLE: &'static str = "Other devices may not show this yet";

    /// `None` when this is the only active device: nothing to warn about. The core does not
    /// publish which Keylet version a device runs, so every other active device "may" be old.
    pub fn make(devices: &[core::DeviceSummaryRecord]) -> Option<Self> {
        let names: Vec<String> = devices
            .iter()
            .filter(|d| !d.this_device && d.status == core::DeviceStatusRecord::Active)
            .map(|d| {
                let name = d.meta.as_ref().map(|m| m.name.trim()).unwrap_or("");
                if !name.is_empty() {
                    return name.to_owned();
                }
                match d.meta.as_ref().map(|m| m.platform.trim()).unwrap_or("") {
                    "" => "Another device".to_owned(),
                    p => format!("A {p} device"),
                }
            })
            .collect();
        if names.is_empty() {
            return None;
        }
        Some(Self {
            title: Self::TITLE.to_owned(),
            message: format!(
                "{} may not have updated Keylet. Devices that haven't updated Keylet won't show notes, cards, identities, SSH keys or collections yet. Nothing is lost: they appear once the device is updated.",
                join_names(&names)
            ),
        })
    }
}

/// "A", "A and B", "A, B and C".
pub fn join_names(names: &[String]) -> String {
    match names {
        [] => String::new(),
        [a] => a.clone(),
        [a, b] => format!("{a} and {b}"),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keylet_ffi as core;

    fn device(
        this: bool,
        name: &str,
        platform: &str,
        status: core::DeviceStatusRecord,
    ) -> core::DeviceSummaryRecord {
        core::DeviceSummaryRecord {
            id: vec![0; 16],
            this_device: this,
            status,
            trusted: true,
            meta: Some(core::DeviceMetaRecord {
                name: name.into(),
                platform: platform.into(),
                model: String::new(),
            }),
            clock_drift: false,
            equivocation: false,
            up_to_date: true,
            receives_lock_all: true,
            wipe: core::DeviceWipeRecord::None,
            protocol: None,
        }
    }

    #[test]
    fn the_notice_names_the_other_active_devices_only() {
        use core::DeviceStatusRecord::{Active, Removed};
        assert_eq!(
            NewTypesNotice::make(&[device(true, "PC", "Windows", Active)]),
            None
        );
        assert_eq!(
            NewTypesNotice::make(&[
                device(true, "PC", "Windows", Active),
                device(false, "Old", "Mac", Removed)
            ]),
            None,
            "a removed device is not warned about"
        );
        let one = NewTypesNotice::make(&[
            device(true, "PC", "Windows", Active),
            device(false, "Sam's iPhone", "iOS", Active),
        ])
        .unwrap();
        assert_eq!(one.title, "Other devices may not show this yet");
        assert!(one.message.starts_with("Sam's iPhone may not have updated Keylet. Devices that haven't updated Keylet won't show notes, cards, identities, SSH keys or collections yet."));
        let two = NewTypesNotice::make(&[
            device(true, "PC", "Windows", Active),
            device(false, "Mac", "macOS", Active),
            device(false, "", "Android", Active),
            device(false, "", "", Active),
        ])
        .unwrap();
        assert!(
            two.message.starts_with(
                "Mac, A Android device and Another device may not have updated Keylet."
            )
        );
    }

    #[test]
    fn names_join_like_the_mac() {
        let n = |v: &[&str]| join_names(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(
            (n(&["A"]), n(&["A", "B"]), n(&["A", "B", "C"])),
            ("A".into(), "A and B".into(), "A, B and C".into())
        );
    }

    #[test]
    fn drafts_keep_clear_and_replace() {
        let base = core::CardRecord {
            id: "ab".into(),
            title: "Visa".into(),
            holder: "Sam".into(),
            brand: String::new(),
            brand_shown: "Visa".into(),
            number: "4242424242424242".into(),
            last_four: "4242".into(),
            expiry_month: Some(4),
            expiry_year: Some(2030),
            code: "123".into(),
            notes: "n".into(),
            favorite: true,
            created_ms: 1,
            modified_ms: 2,
            trashed_ms: None,
            collections: Vec::new(),
        };
        let keep_all = CardDraft {
            title: " Visa ".into(),
            ..Default::default()
        }
        .into_input(Some(&base));
        assert_eq!(
            (
                keep_all.number.as_str(),
                keep_all.code.as_str(),
                keep_all.holder.as_str()
            ),
            ("4242424242424242", "123", "Sam")
        );
        assert!(keep_all.favorite);
        assert_eq!(
            (keep_all.expiry_month, keep_all.expiry_year),
            (None, None),
            "expiry is always taken as sent"
        );
        let cleared = CardDraft {
            title: "V".into(),
            code: Some(String::new()),
            number: Some("5555".into()),
            ..Default::default()
        }
        .into_input(Some(&base));
        assert_eq!(
            (cleared.code.as_str(), cleared.number.as_str()),
            ("", "5555")
        );
    }

    #[test]
    fn details_never_carry_the_secrets() {
        let card = core::CardRecord {
            id: "c".into(),
            title: "Visa".into(),
            holder: "Sam".into(),
            brand: String::new(),
            brand_shown: "Visa".into(),
            number: "4242424242424242".into(),
            last_four: "4242".into(),
            expiry_month: Some(4),
            expiry_year: Some(2030),
            code: "987".into(),
            notes: String::new(),
            favorite: false,
            created_ms: 1,
            modified_ms: 2,
            trashed_ms: None,
            collections: vec!["aa".into()],
        };
        let d = ItemDetail::from_card(&card);
        let json = serde_json::to_string(&d).unwrap();
        assert!(
            !json.contains("4242424242424242") && !json.contains("987"),
            "{json}"
        );
        assert!(json.contains("\"lastFour\":\"4242\"") && json.contains("\"hasNumber\":true"));
        assert_eq!(
            d.summary.subtitle,
            "Visa \u{2022}\u{2022}\u{2022}\u{2022} 4242"
        );
        assert_eq!(d.summary.collections, vec!["aa".to_string()]);

        let ident = core::IdentityRecord {
            id: "i".into(),
            title: "Me".into(),
            name_title: String::new(),
            first_name: "Sam".into(),
            middle_name: String::new(),
            last_name: "Lee".into(),
            address1: String::new(),
            address2: String::new(),
            address3: String::new(),
            city: String::new(),
            region: String::new(),
            postal_code: String::new(),
            country: String::new(),
            email: "s@x.test".into(),
            phone: String::new(),
            company: String::new(),
            username: String::new(),
            national_id: "123-45-6789".into(),
            passport: "P1234567".into(),
            license: "L-998877".into(),
            notes: String::new(),
            favorite: false,
            created_ms: 1,
            modified_ms: 2,
            trashed_ms: None,
            collections: Vec::new(),
        };
        let json = serde_json::to_string(&ItemDetail::from_identity(&ident)).unwrap();
        for secret in ["123-45-6789", "P1234567", "L-998877"] {
            assert!(!json.contains(secret), "{json}");
        }
        assert!(json.contains("\"hasNationalId\":true"));
    }
}
