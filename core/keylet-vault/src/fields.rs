//! The mapping between the sync engine's field registers and the [`Login`] view
//! (ADR 0003 §4 and §8).

use crate::model::Login;
use keylet_cbor::Value;
use keylet_sync::ItemState;

/// Field ids of the item model (ADR 0003 §4).
pub(crate) mod id {
    pub const TYPE: u64 = 0;
    pub const FAVORITE: u64 = 1;
    pub const TRASHED: u64 = 2;
    pub const CREATED: u64 = 3;
    pub const MODIFIED: u64 = 4;
    pub const TITLE: u64 = 16;
    pub const USERNAME: u64 = 17;
    pub const PASSWORD: u64 = 18;
    pub const URLS: u64 = 19;
    pub const NOTES: u64 = 20;
    pub const TOTP: u64 = 21;
    pub const PASSKEY: u64 = 22;
}

/// Every field this client maps onto [`Login`].
const KNOWN: [u64; 12] = [
    id::TYPE,
    id::FAVORITE,
    id::TRASHED,
    id::CREATED,
    id::MODIFIED,
    id::TITLE,
    id::USERNAME,
    id::PASSWORD,
    id::URLS,
    id::NOTES,
    id::TOTP,
    id::PASSKEY,
];

/// Item type number of a login.
const TYPE_LOGIN: i128 = 0;

fn int(n: i64) -> Value {
    Value::Int(i128::from(n))
}

fn text(s: &str) -> Value {
    Value::Text(s.to_owned())
}

fn urls_value(urls: &[String]) -> Value {
    Value::Array(urls.iter().map(|u| text(u)).collect())
}

fn opt_text(v: Option<&str>) -> Value {
    v.map_or(Value::Null, text)
}

fn opt_int(v: Option<i64>) -> Value {
    v.map_or(Value::Null, int)
}

/// The Login view of an item, or `None` for tombstones, partial items and other item types.
/// Lenient: a missing, null or wrong-typed value shows as the default for its field.
pub(crate) fn login_of(state: &ItemState) -> Option<Login> {
    if !state.visible() || state.value(id::TYPE) != Some(&Value::Int(TYPE_LOGIN)) {
        return None;
    }
    let text_of = |f: u64| match state.value(f) {
        Some(Value::Text(s)) => s.clone(),
        _ => String::new(),
    };
    let int_of = |f: u64| match state.value(f) {
        Some(Value::Int(i)) => i64::try_from(*i).ok(),
        _ => None,
    };
    let urls = match state.value(id::URLS) {
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|v| match v {
                Value::Text(s) => Some(s.clone()),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    };
    let mut extra: Vec<(u64, Value)> = state
        .fields()
        .filter(|(f, _)| !KNOWN.contains(f))
        .filter_map(|(f, r)| {
            let v = r.winner()?.value.get();
            (*v != Value::Null).then(|| (f, v.clone()))
        })
        .collect();
    // A passkey this client can decode is a typed field; one it cannot (for example a newer
    // algorithm) stays a raw unknown field so it round-trips untouched.
    let passkey = match state.value(id::PASSKEY) {
        None | Some(Value::Null) => None,
        Some(v) => {
            let p = keylet_passkey::Passkey::from_cbor(v).ok();
            if p.is_none() {
                extra.push((id::PASSKEY, v.clone()));
                extra.sort_by_key(|(f, _)| *f);
            }
            p
        }
    };
    Some(Login {
        title: text_of(id::TITLE),
        username: text_of(id::USERNAME),
        password: text_of(id::PASSWORD),
        urls,
        notes: text_of(id::NOTES),
        totp: match state.value(id::TOTP) {
            Some(Value::Text(s)) => Some(s.clone()),
            _ => None,
        },
        favorite: matches!(state.value(id::FAVORITE), Some(Value::Bool(true))),
        created_ms: int_of(id::CREATED).unwrap_or(0),
        modified_ms: int_of(id::MODIFIED).unwrap_or(0),
        trashed_ms: int_of(id::TRASHED),
        extra,
        passkey,
    })
}

/// Every write that creates `l` as a new item.
pub(crate) fn writes_for_new(l: &Login) -> Vec<(u64, Value)> {
    let mut w = vec![
        (id::TYPE, Value::Int(TYPE_LOGIN)),
        (id::FAVORITE, Value::Bool(l.favorite)),
        (id::CREATED, int(l.created_ms)),
        (id::MODIFIED, int(l.modified_ms)),
        (id::TITLE, text(&l.title)),
        (id::USERNAME, text(&l.username)),
        (id::PASSWORD, text(&l.password)),
        (id::URLS, urls_value(&l.urls)),
        (id::NOTES, text(&l.notes)),
    ];
    if let Some(t) = &l.totp {
        w.push((id::TOTP, text(t)));
    }
    if let Some(t) = l.trashed_ms {
        w.push((id::TRASHED, int(t)));
    }
    if let Some(p) = &l.passkey {
        w.push(passkey_write(p));
    }
    w.extend(
        l.extra
            .iter()
            .filter(|(k, _)| !KNOWN.contains(k) || (*k == id::PASSKEY && l.passkey.is_none()))
            .map(|(k, v)| (*k, v.clone())),
    );
    w
}

/// The field-22 write for a passkey. The value holds the private key; `Value: Zeroize` and the
/// sync engine takes ownership of it (the caller's copy is dropped by the engine).
fn passkey_write(p: &keylet_passkey::Passkey) -> (u64, Value) {
    (id::PASSKEY, p.to_cbor())
}

/// The writes that turn `old` into `new`: one per known field whose value differs, plus each
/// unknown field of `new` that changed. An unknown field missing from `new` is not cleared.
/// `MODIFIED` is the caller's to add.
pub(crate) fn diff(old: &Login, new: &Login) -> Vec<(u64, Value)> {
    let mut w = Vec::new();
    if old.favorite != new.favorite {
        w.push((id::FAVORITE, Value::Bool(new.favorite)));
    }
    if old.trashed_ms != new.trashed_ms {
        w.push((id::TRASHED, opt_int(new.trashed_ms)));
    }
    if old.created_ms != new.created_ms {
        w.push((id::CREATED, int(new.created_ms)));
    }
    if old.modified_ms != new.modified_ms {
        w.push((id::MODIFIED, int(new.modified_ms)));
    }
    if old.title != new.title {
        w.push((id::TITLE, text(&new.title)));
    }
    if old.username != new.username {
        w.push((id::USERNAME, text(&new.username)));
    }
    if old.password != new.password {
        w.push((id::PASSWORD, text(&new.password)));
    }
    if old.urls != new.urls {
        w.push((id::URLS, urls_value(&new.urls)));
    }
    if old.notes != new.notes {
        w.push((id::NOTES, text(&new.notes)));
    }
    if old.totp != new.totp {
        w.push((id::TOTP, opt_text(new.totp.as_deref())));
    }
    let passkey_written = old.passkey != new.passkey;
    if passkey_written {
        w.push(match &new.passkey {
            Some(p) => passkey_write(p),
            None => (id::PASSKEY, Value::Null),
        });
    }
    for (k, v) in &new.extra {
        if KNOWN.contains(k) && !(*k == id::PASSKEY && new.passkey.is_none() && !passkey_written) {
            continue;
        }
        let same = old.extra.iter().any(|(ok, ov)| ok == k && ov == v);
        if !same {
            w.push((*k, v.clone()));
        }
    }
    w
}

/// The migration mapping of a Milestone A flat login (ADR 0003 §8): the writes of a new item
/// with the stored times and trash state. Unknown keys 1-15 were reserved and are dropped.
pub(crate) fn from_flat(l: &Login) -> Vec<(u64, Value)> {
    let mut w = writes_for_new(l);
    w.retain(|(k, _)| KNOWN.contains(k) || *k >= 26);
    w
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diff_is_minimal() {
        let mut a = Login::new("t", "u", "p");
        a.extra = vec![(30, Value::Int(1)), (31, Value::Int(2))];
        let mut b = a.clone();
        assert!(diff(&a, &b).is_empty());
        b.password = "q".into();
        b.totp = Some("x".into());
        b.extra = vec![(30, Value::Int(1)), (31, Value::Int(3))];
        let mut keys: Vec<u64> = diff(&a, &b).into_iter().map(|(k, _)| k).collect();
        keys.sort_unstable();
        assert_eq!(keys, [id::PASSWORD, id::TOTP, 31]);
        b.extra.clear();
        assert!(diff(&a, &b).iter().all(|(k, _)| *k != 30 && *k != 31));
    }

    #[test]
    fn from_flat_drops_reserved_keys() {
        let mut a = Login::new("t", "u", "p");
        a.extra = vec![(5, Value::Int(1)), (26, Value::Int(2))];
        let keys: Vec<u64> = from_flat(&a).into_iter().map(|(k, _)| k).collect();
        assert!(keys.contains(&26) && !keys.contains(&5));
    }
}
