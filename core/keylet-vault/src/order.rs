//! Fractional sort keys for the collection list (ADR 0011 §5.4): strings over a 62-digit
//! alphabet, read as binary-point fractions and compared as strings, so a key can always be
//! made between two others and drag-reordering writes one key. Equal keys tie-break by id at
//! the reader.

const DIGITS: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

fn digit(c: Option<u8>) -> usize {
    c.and_then(|c| DIGITS.iter().position(|d| *d == c))
        .unwrap_or(0)
}

/// A key strictly between `a` (empty = the start) and `b` (`None` = the end).
fn midpoint(a: &[u8], b: Option<&[u8]>) -> Vec<u8> {
    if let Some(b) = b {
        // Drop the common prefix.
        let mut n = 0;
        while n < b.len() && a.get(n).copied().unwrap_or(DIGITS[0]) == b[n] {
            n += 1;
        }
        if n > 0 {
            let mut out = b[..n].to_vec();
            out.extend(midpoint(a.get(n..).unwrap_or(&[]), Some(&b[n..])));
            return out;
        }
    }
    let da = digit(a.first().copied());
    let db = b.map_or(DIGITS.len(), |b| digit(b.first().copied()));
    if db - da > 1 {
        return vec![DIGITS[(da + db).div_ceil(2)]];
    }
    // The first digits are consecutive.
    if let Some(b) = b
        && b.len() > 1
    {
        return b[..1].to_vec();
    }
    let mut out = vec![DIGITS[da]];
    out.extend(midpoint(a.get(1..).unwrap_or(&[]), None));
    out
}

/// A short key after `a` (the common case: a new collection goes last): the first digit that is
/// not the top digit goes up by one, or `V` is appended to a key of top digits. Grows one
/// character per ~31 appends, where repeated midpoints would grow one per ~6.
fn append_after(a: &str) -> String {
    let top = DIGITS[DIGITS.len() - 1];
    match a.bytes().position(|c| c != top) {
        _ if a.is_empty() => "V".to_owned(),
        Some(i) => {
            let mut out = a.as_bytes()[..i].to_vec();
            out.push(DIGITS[digit(Some(a.as_bytes()[i])) + 1]);
            String::from_utf8(out).unwrap_or_default()
        }
        None => format!("{a}V"),
    }
}

fn valid(k: &str) -> bool {
    k.bytes().all(|c| DIGITS.contains(&c)) && !k.ends_with('0')
}

/// A sort key strictly between `before` and `after`: `None` for either means the start or the
/// end of the list. Keys use the digits `0-9A-Za-z` and never end in `0`.
///
/// # Errors
/// [`crate::Error::InvalidItem`] if a key is malformed or `before >= after`.
pub fn sort_key_between(before: Option<&str>, after: Option<&str>) -> Result<String, crate::Error> {
    let bad = crate::Error::InvalidItem("bad sort key");
    let a = before.filter(|k| !k.is_empty());
    if a.is_some_and(|k| !valid(k)) || after.is_some_and(|k| !valid(k) || k.is_empty()) {
        return Err(bad);
    }
    if let (Some(a), Some(b)) = (a, after)
        && a >= b
    {
        return Err(bad);
    }
    if after.is_none() {
        return Ok(append_after(a.unwrap_or("")));
    }
    let out = midpoint(a.unwrap_or("").as_bytes(), after.map(str::as_bytes));
    String::from_utf8(out).map_err(|_| bad)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(a: Option<&str>, b: Option<&str>) -> String {
        let k = sort_key_between(a, b).unwrap();
        assert!(valid(&k), "{k}");
        if let Some(a) = a {
            assert!(a < k.as_str(), "{a} < {k}");
        }
        if let Some(b) = b {
            assert!(k.as_str() < b, "{k} < {b}");
        }
        k
    }

    #[test]
    fn between_keys() {
        let first = check(None, None);
        let second = check(Some(&first), None);
        let before = check(None, Some(&first));
        let mid = check(Some(&first), Some(&second));
        assert!(before < first && first < mid && mid < second);
    }

    #[test]
    fn many_appends_stay_short_and_ordered() {
        let mut keys = vec![check(None, None)];
        for _ in 0..500 {
            keys.push(check(keys.last().map(String::as_str), None));
        }
        assert!(keys.windows(2).all(|w| w[0] < w[1]));
        assert!(keys.iter().all(|k| k.len() <= 24), "{:?}", keys.last());
    }

    #[test]
    fn repeated_insertion_between_neighbours() {
        let (mut lo, hi) = (check(None, None), check(Some("V"), None));
        for _ in 0..200 {
            lo = check(Some(&lo), Some(&hi));
        }
        assert!(lo.as_str() < hi.as_str());
    }

    #[test]
    fn rejects_bad_input() {
        assert!(sort_key_between(Some("b"), Some("a")).is_err());
        assert!(sort_key_between(Some("a"), Some("a")).is_err());
        assert!(sort_key_between(Some("a0"), None).is_err());
        assert!(sort_key_between(Some("a-"), None).is_err());
        assert!(sort_key_between(None, Some("")).is_err());
    }
}
