//! Plain-text exports for moving out of Keylet. The output contains every password and passkey
//! key in the clear and is only for a user-requested export.

use crate::time::format_rfc3339;
use data_encoding::BASE64URL_NOPAD;
use keylet_passkey::Algorithm;
use keylet_vault::Login;
use serde_json::{Value, json};
use std::io::{self, Write};
use zeroize::{Zeroize, Zeroizing};

/// A writer into a zeroizing buffer that, when it must grow, copies into a bigger buffer and
/// wipes the old one (a plain `Vec` would leave the old allocation, secrets included, behind).
struct ZeroWriter(Zeroizing<Vec<u8>>);

impl Write for ZeroWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let need = self.0.len() + buf.len();
        if need > self.0.capacity() {
            let cap = need.max(self.0.capacity() * 2).max(4096);
            let mut bigger = Zeroizing::new(Vec::with_capacity(cap));
            bigger.extend_from_slice(&self.0);
            std::mem::swap(&mut self.0, &mut bigger);
        }
        self.0.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Wipes every string in a JSON tree.
fn scrub(v: &mut Value) {
    match v {
        Value::String(s) => s.zeroize(),
        Value::Array(a) => a.iter_mut().for_each(scrub),
        Value::Object(o) => o.iter_mut().for_each(|(_, v)| scrub(v)),
        _ => {}
    }
}

fn date_or_null(ms: i64) -> Value {
    if ms == 0 {
        Value::Null
    } else {
        Value::String(format_rfc3339(ms))
    }
}

fn item(l: &Login) -> Value {
    let uris: Vec<Value> = l
        .urls
        .iter()
        .map(|u| json!({"match": null, "uri": u}))
        .collect();
    let fido: Vec<Value> = l
        .passkey
        .iter()
        .map(|p| {
            let key = p.export_private_key_pkcs8();
            let (alg, curve) = match p.algorithm() {
                Algorithm::Es256 => ("ECDSA", "P-256"),
                Algorithm::EdDsa => ("EdDSA", "Ed25519"),
            };
            json!({
                "credentialId": format!("b64.{}", BASE64URL_NOPAD.encode(&p.credential_id)),
                "keyType": "public-key",
                "keyAlgorithm": alg,
                "keyCurve": curve,
                "keyValue": BASE64URL_NOPAD.encode(&key),
                "rpId": p.rp_id,
                "rpName": p.rp_id,
                "userHandle": BASE64URL_NOPAD.encode(&p.user_handle),
                "userName": p.user_name,
                "userDisplayName": p.user_display_name,
                "counter": "0",
                "discoverable": "true",
                "creationDate": format_rfc3339(p.created_ms),
            })
        })
        .collect();
    json!({
        "type": 1,
        "reprompt": 0,
        "name": l.title,
        "notes": if l.notes.is_empty() { Value::Null } else { Value::String(l.notes.clone()) },
        "favorite": l.favorite,
        "login": {
            "uris": uris,
            "username": l.username,
            "password": l.password,
            "totp": l.totp,
            "fido2Credentials": fido,
        },
        "collectionIds": null,
        "folderId": null,
        "organizationId": null,
        "creationDate": date_or_null(l.created_ms),
        "revisionDate": date_or_null(l.modified_ms),
        "deletedDate": l.trashed_ms.map_or(Value::Null, |t| Value::String(format_rfc3339(t))),
    })
}

/// Exports `logins` as a Bitwarden unencrypted JSON file, pretty-printed:
/// `{"encrypted":false,"folders":[],"items":[...]}`. Passkeys go into `fido2Credentials` with
/// their PKCS#8 private key; `extra` fields and the sign counter are not exported. Dates are
/// `null` when 0. Every intermediate copy of a secret that this function owns (the JSON tree,
/// the output buffer while it grows) is zeroized; short-lived temporaries inside `serde_json`
/// and the `json!` macro (escaped copies, base64 text) are the copies it cannot reach.
#[must_use]
pub fn export_bitwarden_json(logins: &[Login]) -> Zeroizing<String> {
    let mut doc = json!({
        "encrypted": false,
        "folders": [],
        "items": logins.iter().map(item).collect::<Vec<_>>(),
    });
    let mut out = ZeroWriter(Zeroizing::new(Vec::new()));
    let ok = serde_json::to_writer_pretty(&mut out, &doc).is_ok();
    scrub(&mut doc);
    if !ok {
        return Zeroizing::new(String::new());
    }
    let bytes = std::mem::take(&mut *out.0);
    // serde_json only writes UTF-8, so this cannot fail.
    Zeroizing::new(String::from_utf8(bytes).unwrap_or_default())
}

const CSV_HEADER: &str = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp";

fn csv_field(out: &mut String, f: &str) {
    let needs = f.contains([',', '"', '\r', '\n']) || f.starts_with(' ') || f.ends_with(' ');
    if !needs {
        out.push_str(f);
        return;
    }
    out.push('"');
    for c in f.chars() {
        if c == '"' {
            out.push('"');
        }
        out.push(c);
    }
    out.push('"');
}

/// Exports `logins` in the Bitwarden CSV layout: a header row, then one `login` row each,
/// `login_uri` being the URLs joined with `,`, fields quoted per RFC 4180 and rows ended with
/// CRLF. Values are written verbatim: no formula-escaping (a leading `=`, `+`, `-` or `@` is
/// left alone), because that would corrupt passwords; open the file in a spreadsheet at your own
/// risk. Passkeys, custom fields and dates are not representable and are left out.
#[must_use]
pub fn export_csv(logins: &[Login]) -> Zeroizing<String> {
    // Upper bound of the output (every field fully quoted), so the buffer never reallocates and
    // leaves an unwiped copy behind.
    let bound = CSV_HEADER.len()
        + 2
        + logins
            .iter()
            .map(|l| {
                let text = l.title.len()
                    + l.notes.len()
                    + l.username.len()
                    + l.password.len()
                    + l.totp.as_ref().map_or(0, String::len)
                    + l.urls.iter().map(|u| u.len() + 1).sum::<usize>();
                2 * text + 64
            })
            .sum::<usize>();
    let mut out = Zeroizing::new(String::with_capacity(bound));
    out.push_str(CSV_HEADER);
    out.push_str("\r\n");
    for l in logins {
        // Comma-separated like Bitwarden, unless a URI holds a comma (then one per line).
        let sep = if l.urls.iter().any(|u| u.contains(',')) {
            "\n"
        } else {
            ","
        };
        let uris = Zeroizing::new(l.urls.join(sep));
        let cells = [
            "",
            if l.favorite { "1" } else { "" },
            "login",
            &l.title,
            &l.notes,
            "",
            "0",
            &uris,
            &l.username,
            &l.password,
            l.totp.as_deref().unwrap_or(""),
        ];
        for (i, c) in cells.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            csv_field(&mut out, c);
        }
        out.push_str("\r\n");
    }
    out
}
