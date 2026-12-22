//! Generated from the Milestone A code (commit ff4bef2) by a throwaway test; values are what that code stored.
pub const PASSWORD: &str = "correct horse battery staple";
pub const KIT: &str = "Z3DK-PKFD-X1JK-TA29-C6JH-DTPE-M3SQ-W";
pub const VAULT_ID: [u8; 16] = [
    201, 153, 160, 7, 143, 152, 95, 90, 35, 115, 51, 198, 94, 7, 14, 146,
];
pub const DEVICE_ID: [u8; 16] = [
    20, 145, 49, 19, 24, 255, 22, 71, 7, 254, 26, 18, 206, 42, 178, 58,
];
pub struct Expected {
    pub id: [u8; 16],
    pub title: &'static str,
    pub username: &'static str,
    pub password: &'static str,
    pub urls: &'static [&'static str],
    pub notes: &'static str,
    pub totp: Option<&'static str>,
    pub favorite: bool,
    pub created_ms: i64,
    pub modified_ms: i64,
    pub trashed_ms: Option<i64>,
    /// Unknown keys as (key, canonical CBOR bytes of the value).
    pub extra: &'static [(u64, &'static [u8])],
}
pub const ITEMS: &[Expected] = &[
    Expected {
        id: [
            241, 132, 128, 24, 114, 149, 214, 9, 190, 97, 3, 53, 254, 99, 240, 139,
        ],
        title: "GitHub",
        username: "octo@example.com",
        password: "hunter3-new",
        urls: &["https://github.com/login", "https://www.github.com"],
        notes: "two\nlines",
        totp: Some("otpauth://totp/GitHub:octo?secret=JBSWY3DPEHPK3PXP&issuer=GitHub"),
        favorite: true,
        created_ms: 1794898482837,
        modified_ms: 1794898482878,
        trashed_ms: None,
        extra: &[],
    },
    Expected {
        id: [
            100, 142, 104, 113, 144, 118, 16, 252, 5, 54, 118, 76, 0, 127, 98, 106,
        ],
        title: "Old bank",
        username: "me",
        password: "pw-bank",
        urls: &["https://bank.example"],
        notes: "",
        totp: None,
        favorite: false,
        created_ms: 1794898482843,
        modified_ms: 1794898482850,
        trashed_ms: Some(1794898482850),
        extra: &[],
    },
    Expected {
        id: [
            174, 236, 6, 230, 19, 20, 204, 65, 26, 226, 70, 238, 1, 12, 239, 151,
        ],
        title: "Future fields",
        username: "f",
        password: "pw-f",
        urls: &[],
        notes: "n",
        totp: Some("JBSWY3DPEHPK3PXP"),
        favorite: false,
        created_ms: 1794898482857,
        modified_ms: 1794898482857,
        trashed_ms: None,
        extra: &[
            (
                5,
                &[
                    112, 114, 101, 115, 101, 114, 118, 101, 100, 32, 108, 111, 119, 32, 107, 101,
                    121,
                ],
            ),
            (
                26,
                &[
                    108, 102, 117, 116, 117, 114, 101, 32, 102, 105, 101, 108, 100,
                ],
            ),
            (99, &[130, 36, 67, 1, 2, 3]),
            (1000, &[161, 1, 246]),
        ],
    },
    Expected {
        id: [
            213, 56, 238, 61, 24, 90, 146, 119, 111, 244, 57, 79, 104, 127, 3, 67,
        ],
        title: "",
        username: "",
        password: "",
        urls: &[],
        notes: "",
        totp: None,
        favorite: false,
        created_ms: 1794898482864,
        modified_ms: 1794898482864,
        trashed_ms: None,
        extra: &[],
    },
    Expected {
        id: [
            212, 72, 219, 114, 226, 159, 26, 72, 33, 123, 38, 127, 8, 10, 160, 169,
        ],
        title: "Ünïcødé ✓ 日本",
        username: "ユーザー",
        password: "pässwörd",
        urls: &["https://例え.jp"],
        notes: "emoji 🎉",
        totp: None,
        favorite: true,
        created_ms: 1794898482871,
        modified_ms: 1794898482871,
        trashed_ms: None,
        extra: &[],
    },
];
