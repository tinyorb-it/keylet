//! Padmé length padding (CRYPTO §14 Q6) and ISO/IEC 7816-4 padding applied inside the AEAD
//! plaintext (§5.5).

use crate::Error;
use zeroize::Zeroizing;

/// Padmé: rounds `l` up so only O(log log l) bits of its length leak (overhead <= 12%).
pub fn padme(l: usize) -> usize {
    if l < 2 {
        return l;
    }
    let e = l.ilog2();
    let s = e.ilog2() + 1;
    let z = e - s;
    let mask = (1usize << z) - 1;
    (l + mask) & !mask
}

/// `floor` if `l <= floor`, else `padme(l)`.
pub fn padded(l: usize, floor: usize) -> usize {
    if l <= floor { floor } else { padme(l) }
}

/// Appends `0x80` then `0x00`s so the result is `padded(data.len() + 1, floor)` bytes.
pub fn pad(data: &[u8], floor: usize) -> Zeroizing<Vec<u8>> {
    let total = padded(data.len() + 1, floor);
    let mut out = Zeroizing::new(Vec::with_capacity(total));
    out.extend_from_slice(data);
    out.push(0x80);
    out.resize(total, 0);
    out
}

/// Removes the padding added by [`pad`] with the same `floor`, rejecting anything malformed or
/// of non-canonical length.
pub fn unpad(buf: &[u8], floor: usize) -> Result<&[u8], Error> {
    let end = buf.iter().rposition(|&b| b != 0).ok_or(Error::BadPadding)?;
    if buf[end] != 0x80 || padded(end + 1, floor) != buf.len() {
        return Err(Error::BadPadding);
    }
    Ok(&buf[..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padme_known_values() {
        // From the PURBs paper's definition.
        for (l, p) in [
            (2, 2),
            (9, 10),
            (100, 104),
            (1000, 1024),
            (1025, 1088),
            (4096, 4096),
            (5000, 5120),
        ] {
            assert_eq!(padme(l), p, "padme({l})");
        }
        for l in 2..20_000usize {
            let p = padme(l);
            assert!(p >= l && (p - l) * 100 <= l * 12, "{l}->{p}");
        }
    }

    #[test]
    fn floor() {
        assert_eq!(padded(10, 256), 256);
        assert_eq!(padded(256, 256), 256);
        assert_eq!(padded(257, 256), padme(257));
    }

    #[test]
    fn pad_roundtrip() {
        for n in [0usize, 1, 100, 254, 255, 256, 257, 1000, 5000] {
            let d = vec![0xAB; n];
            let p = pad(&d, 256);
            assert_eq!(p.len(), padded(n + 1, 256));
            assert_eq!(unpad(&p, 256).unwrap(), &d[..]);
        }
    }

    #[test]
    fn unpad_rejects_malformed() {
        assert!(unpad(&[], 256).is_err());
        assert!(unpad(&[0; 256], 256).is_err());
        let mut p = pad(b"hi", 256).to_vec();
        p[255] = 1;
        assert!(unpad(&p, 256).is_err());
        let mut p = pad(b"hi", 256).to_vec();
        p.push(0); // non-canonical length
        assert!(unpad(&p, 256).is_err());
        assert!(unpad(&[0x80], 256).is_err()); // too short for the floor
    }
}
