#![forbid(unsafe_code)]

//! `keylet-cbor`: a small deterministic CBOR (RFC 8949 §4.2.1) codec: definite lengths, shortest integers,
//! map keys sorted by their encoded bytes. The decoder rejects anything non-canonical, so
//! `decode(bytes)` succeeding means `encode(decode(bytes)) == bytes`.
//!
//! Floats, tags and simple values other than false/true/null are not supported.

use zeroize::Zeroize;

/// A CBOR data item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// Integer in `-2^64 ..= 2^64-1`.
    Int(i128),
    /// Byte string.
    Bytes(Vec<u8>),
    /// Text string.
    Text(String),
    /// Array.
    Array(Vec<Value>),
    /// Map as ordered pairs (canonical order is enforced on encode and decode).
    Map(Vec<(Value, Value)>),
    /// Boolean.
    Bool(bool),
    /// Null.
    Null,
}

/// Decoding failure. Carries no content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CborError {
    /// Input ended early, had trailing bytes, or used an unsupported construct.
    #[error("malformed CBOR")]
    Malformed,
    /// Valid CBOR that is not in deterministic form.
    #[error("non-canonical CBOR")]
    NonCanonical,
}

const MAX_DEPTH: usize = 16;

impl Zeroize for Value {
    fn zeroize(&mut self) {
        match self {
            Value::Int(i) => i.zeroize(),
            Value::Bytes(b) => b.zeroize(),
            Value::Text(s) => s.zeroize(),
            Value::Array(a) => a.iter_mut().for_each(Zeroize::zeroize),
            Value::Map(m) => m.iter_mut().for_each(|(k, v)| {
                k.zeroize();
                v.zeroize();
            }),
            Value::Bool(_) | Value::Null => {}
        }
    }
}

fn head(out: &mut Vec<u8>, major: u8, n: u64) {
    let m = major << 5;
    match n {
        0..=23 => out.push(m | n as u8),
        24..=0xff => out.extend_from_slice(&[m | 24, n as u8]),
        0x100..=0xffff => {
            out.push(m | 25);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(m | 26);
            out.extend_from_slice(&(n as u32).to_be_bytes());
        }
        _ => {
            out.push(m | 27);
            out.extend_from_slice(&n.to_be_bytes());
        }
    }
}

/// Encodes `v` in deterministic form. Integers outside CBOR's 64-bit range are clamped (they
/// cannot be produced by [`decode`]).
pub fn encode(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    encode_into(v, &mut out);
    out
}

fn encode_into(v: &Value, out: &mut Vec<u8>) {
    match v {
        Value::Int(i) if *i >= 0 => head(out, 0, u64::try_from(*i).unwrap_or(u64::MAX)),
        Value::Int(i) => head(out, 1, u64::try_from(-1 - *i).unwrap_or(u64::MAX)),
        Value::Bytes(b) => {
            head(out, 2, b.len() as u64);
            out.extend_from_slice(b);
        }
        Value::Text(s) => {
            head(out, 3, s.len() as u64);
            out.extend_from_slice(s.as_bytes());
        }
        Value::Array(a) => {
            head(out, 4, a.len() as u64);
            a.iter().for_each(|x| encode_into(x, out));
        }
        Value::Map(m) => {
            let mut entries: Vec<(Vec<u8>, &Value)> =
                m.iter().map(|(k, v)| (encode(k), v)).collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            head(out, 5, entries.len() as u64);
            for (k, v) in entries {
                out.extend_from_slice(&k);
                encode_into(v, out);
            }
        }
        Value::Bool(false) => out.push(0xf4),
        Value::Bool(true) => out.push(0xf5),
        Value::Null => out.push(0xf6),
    }
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], CborError> {
        let end = self.pos.checked_add(n).ok_or(CborError::Malformed)?;
        let s = self.buf.get(self.pos..end).ok_or(CborError::Malformed)?;
        self.pos = end;
        Ok(s)
    }

    /// Reads an initial byte and its argument, enforcing the shortest form.
    fn head(&mut self) -> Result<(u8, u8, u64), CborError> {
        let b = self.take(1)?[0];
        let (major, info) = (b >> 5, b & 0x1f);
        let n = match info {
            0..=23 => u64::from(info),
            24 => {
                let n = u64::from(self.take(1)?[0]);
                if n < 24 {
                    return Err(CborError::NonCanonical);
                }
                n
            }
            25 => {
                let n = u64::from(u16::from_be_bytes(
                    self.take(2)?.try_into().map_err(|_| CborError::Malformed)?,
                ));
                if n <= 0xff {
                    return Err(CborError::NonCanonical);
                }
                n
            }
            26 => {
                let n = u64::from(u32::from_be_bytes(
                    self.take(4)?.try_into().map_err(|_| CborError::Malformed)?,
                ));
                if n <= 0xffff {
                    return Err(CborError::NonCanonical);
                }
                n
            }
            27 => {
                let n =
                    u64::from_be_bytes(self.take(8)?.try_into().map_err(|_| CborError::Malformed)?);
                if n <= 0xffff_ffff {
                    return Err(CborError::NonCanonical);
                }
                n
            }
            _ => return Err(CborError::Malformed), // indefinite lengths and reserved values
        };
        Ok((major, info, n))
    }

    fn value(&mut self, depth: usize) -> Result<Value, CborError> {
        if depth > MAX_DEPTH {
            return Err(CborError::Malformed);
        }
        // Simple values share major type 7 and carry no argument.
        if let Some(&b) = self.buf.get(self.pos)
            && b >> 5 == 7
        {
            self.pos += 1;
            return match b {
                0xf4 => Ok(Value::Bool(false)),
                0xf5 => Ok(Value::Bool(true)),
                0xf6 => Ok(Value::Null),
                _ => Err(CborError::Malformed),
            };
        }
        let (major, _, n) = self.head()?;
        let len = || usize::try_from(n).map_err(|_| CborError::Malformed);
        match major {
            0 => Ok(Value::Int(i128::from(n))),
            1 => Ok(Value::Int(-1 - i128::from(n))),
            2 => Ok(Value::Bytes(self.take(len()?)?.to_vec())),
            3 => {
                let s =
                    std::str::from_utf8(self.take(len()?)?).map_err(|_| CborError::Malformed)?;
                Ok(Value::Text(s.to_owned()))
            }
            4 => {
                let n = len()?;
                // Every element needs at least one byte, which bounds the allocation.
                if n > self.buf.len() - self.pos {
                    return Err(CborError::Malformed);
                }
                let mut a = Vec::with_capacity(n);
                for _ in 0..n {
                    a.push(self.value(depth + 1)?);
                }
                Ok(Value::Array(a))
            }
            5 => {
                let n = len()?;
                if n > (self.buf.len() - self.pos) / 2 {
                    return Err(CborError::Malformed);
                }
                let mut m = Vec::with_capacity(n);
                let buf: &'a [u8] = self.buf;
                let mut prev: Option<&[u8]> = None;
                for _ in 0..n {
                    let start = self.pos;
                    let k = self.value(depth + 1)?;
                    let kb = &buf[start..self.pos];
                    if prev.is_some_and(|p| p >= kb) {
                        return Err(CborError::NonCanonical);
                    }
                    prev = Some(kb);
                    m.push((k, self.value(depth + 1)?));
                }
                Ok(Value::Map(m))
            }
            _ => Err(CborError::Malformed), // tags
        }
    }
}

/// Decodes exactly one canonical value, rejecting trailing bytes.
pub fn decode(buf: &[u8]) -> Result<Value, CborError> {
    let mut r = Reader { buf, pos: 0 };
    let v = r.value(0)?;
    if r.pos != buf.len() {
        return Err(CborError::Malformed);
    }
    Ok(v)
}

/// Decodes one canonical value at the start of `buf` and returns it with the number of bytes
/// it took. Used to split `Op_bytes ‖ signature block` (ADR 0013 §4.7).
pub fn decode_prefix(buf: &[u8]) -> Result<(Value, usize), CborError> {
    let mut r = Reader { buf, pos: 0 };
    let v = r.value(0)?;
    Ok((v, r.pos))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_prefix_reports_the_length() {
        let mut b = encode(&Value::Map(vec![(Value::Int(0), Value::Int(2))]));
        let n = b.len();
        b.extend_from_slice(&[1, 2, 3]);
        let (v, used) = decode_prefix(&b).unwrap();
        assert_eq!(used, n);
        assert_eq!(v, Value::Map(vec![(Value::Int(0), Value::Int(2))]));
        assert!(decode(&b).is_err());
    }

    #[test]
    fn rfc8949_examples() {
        assert_eq!(encode(&Value::Int(0)), [0x00]);
        assert_eq!(encode(&Value::Int(23)), [0x17]);
        assert_eq!(encode(&Value::Int(24)), [0x18, 0x18]);
        assert_eq!(encode(&Value::Int(1000)), [0x19, 0x03, 0xe8]);
        assert_eq!(
            encode(&Value::Int(1_000_000)),
            [0x1a, 0x00, 0x0f, 0x42, 0x40]
        );
        assert_eq!(encode(&Value::Int(-1)), [0x20]);
        assert_eq!(encode(&Value::Int(-1000)), [0x39, 0x03, 0xe7]);
        assert_eq!(
            encode(&Value::Text("IETF".into())),
            [0x64, b'I', b'E', b'T', b'F']
        );
        assert_eq!(
            encode(&Value::Array(vec![
                Value::Int(1),
                Value::Int(2),
                Value::Int(3)
            ])),
            [0x83, 1, 2, 3]
        );
        assert_eq!(encode(&Value::Bool(true)), [0xf5]);
    }

    #[test]
    fn map_keys_are_sorted_on_encode() {
        let m = Value::Map(vec![
            (Value::Int(24), Value::Null),
            (Value::Int(1), Value::Null),
            (Value::Int(-1), Value::Null),
        ]);
        let b = encode(&m);
        assert_eq!(b, [0xa3, 0x01, 0xf6, 0x18, 0x18, 0xf6, 0x20, 0xf6]);
        assert!(decode(&b).is_ok());
    }

    #[test]
    fn rejects_non_canonical() {
        assert_eq!(decode(&[0x18, 0x05]), Err(CborError::NonCanonical)); // long int
        assert_eq!(decode(&[0x5f, 0xff]), Err(CborError::Malformed)); // indefinite
        assert_eq!(
            decode(&[0xa2, 0x02, 0xf6, 0x01, 0xf6]),
            Err(CborError::NonCanonical)
        ); // order
        assert_eq!(
            decode(&[0xa2, 0x01, 0xf6, 0x01, 0xf6]),
            Err(CborError::NonCanonical)
        ); // dup
        assert_eq!(decode(&[0x00, 0x00]), Err(CborError::Malformed)); // trailing
        assert_eq!(decode(&[0xf9, 0, 0]), Err(CborError::Malformed)); // float
        assert_eq!(decode(&[0xc1, 0x00]), Err(CborError::Malformed)); // tag
        assert_eq!(decode(&[0x64, b'a']), Err(CborError::Malformed)); // short
        assert_eq!(
            decode(&[0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
            Err(CborError::Malformed)
        );
        assert!(decode(&[0x61, 0xff]).is_err()); // invalid utf-8
    }

    #[test]
    fn deep_nesting_does_not_overflow() {
        assert!(decode(&[0x81; 10_000]).is_err());
    }

    #[test]
    fn roundtrip_nested() {
        let v = Value::Map(vec![
            (
                Value::Int(1),
                Value::Array(vec![
                    Value::Text("x".into()),
                    Value::Bytes(vec![1, 2]),
                    Value::Int(-70000),
                ]),
            ),
            (Value::Text("k".into()), Value::Int(i128::from(u64::MAX))),
            (Value::Int(-1 - i128::from(u64::MAX)), Value::Bool(false)),
        ]);
        let b = encode(&v);
        assert_eq!(encode(&decode(&b).unwrap()), b);
    }
}
