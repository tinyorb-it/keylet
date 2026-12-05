//! Strict CBOR accessors shared by the decoders.

use crate::Error;
use keylet_cbor::Value;

pub(crate) fn int_value(n: u64) -> Value {
    Value::Int(i128::from(n))
}

pub(crate) fn int(v: &Value) -> Result<u64, Error> {
    match v {
        Value::Int(i) => u64::try_from(*i).map_err(|_| Error::Malformed("integer range")),
        _ => Err(Error::Malformed("expected integer")),
    }
}

pub(crate) fn boolean(v: &Value) -> Result<bool, Error> {
    match v {
        Value::Bool(b) => Ok(*b),
        _ => Err(Error::Malformed("expected boolean")),
    }
}

pub(crate) fn bytes(v: &Value) -> Result<&[u8], Error> {
    match v {
        Value::Bytes(b) => Ok(b),
        _ => Err(Error::Malformed("expected byte string")),
    }
}

pub(crate) fn array<const N: usize>(v: &Value) -> Result<[u8; N], Error> {
    bytes(v)?
        .try_into()
        .map_err(|_| Error::Malformed("byte string length"))
}

pub(crate) fn items(v: &Value) -> Result<&[Value], Error> {
    match v {
        Value::Array(a) => Ok(a),
        _ => Err(Error::Malformed("expected array")),
    }
}

pub(crate) fn pairs(v: &Value) -> Result<&[(Value, Value)], Error> {
    match v {
        Value::Map(m) => Ok(m),
        _ => Err(Error::Malformed("expected map")),
    }
}

/// A map whose keys are exactly the integers `0..n`; returns the values in key order.
pub(crate) fn exact_map(v: &Value, n: usize) -> Result<Vec<&Value>, Error> {
    let m = pairs(v)?;
    if m.len() != n {
        return Err(Error::Malformed("map size"));
    }
    for (i, (k, _)) in m.iter().enumerate() {
        if int(k)? != i as u64 {
            return Err(Error::Malformed("map keys"));
        }
    }
    Ok(m.iter().map(|(_, v)| v).collect())
}
