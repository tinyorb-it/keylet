//! CPACE-RISTR255-SHA512 per draft-irtf-cfrg-cpace-21 (ristretto255 + SHA-512, section 8.3),
//! initiator-responder mode (`transcript_ir`), plus the symmetric `transcript_oc` for completeness.
//!
//! Every function here is a direct transcription of the draft's pseudocode; the draft's test
//! vectors (`vectors/cpace-ristretto255.json`) are checked in the tests.

use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// `G_Ristretto255.DSI`.
pub const DSI: &[u8] = b"CPaceRistretto255";
/// `DSI_ISK = DSI || "_ISK"`.
pub const DSI_ISK: &[u8] = b"CPaceRistretto255_ISK";
/// SHA-512 input block size (`H.s_in_bytes`).
pub const S_IN_BYTES: usize = 128;
/// Length of an encoded group element.
pub const POINT_LEN: usize = 32;
/// Length of the intermediate session key `ISK` (SHA-512 output).
pub const ISK_LEN: usize = 64;

/// CPace failures. Carry no secret material.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CpaceError {
    /// The peer's element does not decode to a valid ristretto255 point.
    #[error("invalid group element")]
    InvalidPoint,
    /// The shared point `K` is the identity: the protocol MUST abort.
    #[error("shared point is the identity")]
    Identity,
    /// A scalar encoding was not canonical.
    #[error("invalid scalar")]
    InvalidScalar,
    /// The OS random number generator failed.
    #[error("random number generator failure")]
    Random,
}

/// LEB128 length prefix followed by `data` (draft A.1.1).
pub fn prepend_len(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 3);
    let mut len = data.len();
    loop {
        if len < 128 {
            out.push(len as u8);
        } else {
            out.push((len & 0x7f) as u8 + 0x80);
        }
        len >>= 7;
        if len == 0 {
            break;
        }
    }
    out.extend_from_slice(data);
    out
}

/// Concatenation of `prepend_len(part)` for each part (draft A.1.3).
pub fn lv_cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.iter().flat_map(|p| prepend_len(p)).collect()
}

/// `generator_string(DSI, PRS, CI, sid, s_in_bytes)` (draft A.2 / 8.1): `lv_cat(DSI, PRS,
/// zero_bytes(len_zpad), CI, sid)`, the zero padding filling the first hash block.
pub fn generator_string(
    dsi: &[u8],
    prs: &[u8],
    ci: &[u8],
    sid: &[u8],
    s_in_bytes: usize,
) -> Vec<u8> {
    let len_zpad = s_in_bytes
        .saturating_sub(1)
        .saturating_sub(prepend_len(prs).len())
        .saturating_sub(prepend_len(dsi).len());
    let zpad = vec![0u8; len_zpad];
    lv_cat(&[dsi, prs, &zpad, ci, sid])
}

/// `G.calculate_generator(H, PRS, sid, CI)` for ristretto255/SHA-512 (draft 8.3): SHA-512 of the
/// generator string (64 bytes) mapped by the ristretto255 element derivation function.
pub fn calculate_generator(prs: &[u8], ci: &[u8], sid: &[u8]) -> RistrettoPoint {
    let gs = Zeroizing::new(generator_string(DSI, prs, ci, sid, S_IN_BYTES));
    let h: [u8; 64] = Sha512::digest(&*gs).into();
    let h = Zeroizing::new(h);
    RistrettoPoint::from_uniform_bytes(&h)
}

/// `G.sample_scalar()`: uniform in `1 ..= l-1` (64 OS-random bytes reduced mod `l`, zero rejected).
pub fn sample_scalar() -> Result<Zeroizing<Scalar>, CpaceError> {
    loop {
        let wide =
            Zeroizing::new(keylet_crypto::random_bytes::<64>().map_err(|_| CpaceError::Random)?);
        let s = Scalar::from_bytes_mod_order_wide(&wide);
        if s != Scalar::ZERO {
            return Ok(Zeroizing::new(s));
        }
    }
}

/// A scalar from its canonical 32-byte little-endian encoding (used by test vectors).
pub fn scalar_from_bytes(bytes: [u8; 32]) -> Result<Zeroizing<Scalar>, CpaceError> {
    Option::<Scalar>::from(Scalar::from_canonical_bytes(bytes))
        .map(Zeroizing::new)
        .ok_or(CpaceError::InvalidScalar)
}

/// `G.scalar_mult(y, g)`: the public encoding of `y * g`.
pub fn scalar_mult(y: &Scalar, g: &RistrettoPoint) -> [u8; POINT_LEN] {
    (y * g).compress().to_bytes()
}

/// `G.scalar_mult_vfy(y, X)`, with the protocol's abort rule folded in: fails if `X` does not
/// decode ([`CpaceError::InvalidPoint`]) or if the result is the identity ([`CpaceError::Identity`]).
pub fn scalar_mult_vfy(
    y: &Scalar,
    x: &[u8; POINT_LEN],
) -> Result<Zeroizing<[u8; POINT_LEN]>, CpaceError> {
    let p = CompressedRistretto(*x)
        .decompress()
        .ok_or(CpaceError::InvalidPoint)?;
    let k = Zeroizing::new((y * p).compress().to_bytes());
    if bool::from(k.ct_eq(&[0u8; POINT_LEN])) {
        return Err(CpaceError::Identity);
    }
    Ok(k)
}

/// `transcript_ir(Ya, ADa, Yb, ADb) = lv_cat(Ya, ADa) || lv_cat(Yb, ADb)` (draft A.3.4).
pub fn transcript_ir(ya: &[u8], ada: &[u8], yb: &[u8], adb: &[u8]) -> Vec<u8> {
    let mut out = lv_cat(&[ya, ada]);
    out.extend_from_slice(&lv_cat(&[yb, adb]));
    out
}

fn lexicographically_larger(a: &[u8], b: &[u8]) -> bool {
    // Rust's slice ordering is exactly the draft's lexicographic order.
    a > b
}

/// `transcript_oc`: ordered concatenation for the symmetric mode (draft A.3.6).
pub fn transcript_oc(ya: &[u8], ada: &[u8], yb: &[u8], adb: &[u8]) -> Vec<u8> {
    let a = lv_cat(&[ya, ada]);
    let b = lv_cat(&[yb, adb]);
    let (first, second) = if lexicographically_larger(&a, &b) {
        (a, b)
    } else {
        (b, a)
    };
    let mut out = b"oc".to_vec();
    out.extend_from_slice(&first);
    out.extend_from_slice(&second);
    out
}

/// `ISK = SHA-512(lv_cat(DSI || "_ISK", sid, K) || transcript)` (draft 7.2).
pub fn isk(sid: &[u8], k: &[u8; POINT_LEN], transcript: &[u8]) -> Zeroizing<[u8; ISK_LEN]> {
    let mut input = Zeroizing::new(lv_cat(&[DSI_ISK, sid, k]));
    input.extend_from_slice(transcript);
    Zeroizing::new(Sha512::digest(&*input).into())
}

/// The initiator-responder `ISK` with empty `ADa`/`ADb` (the Keylet configuration).
pub fn isk_ir(sid: &[u8], k: &[u8; POINT_LEN], ya: &[u8], yb: &[u8]) -> Zeroizing<[u8; ISK_LEN]> {
    isk(sid, k, &transcript_ir(ya, b"", yb, b""))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn h(v: &Value) -> Vec<u8> {
        hex::decode(v.as_str().unwrap()).unwrap()
    }
    fn a32(v: &Value) -> [u8; 32] {
        h(v).try_into().unwrap()
    }

    fn vectors() -> Value {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../vectors/cpace-ristretto255.json"
        );
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    #[test]
    fn draft_21_vectors() {
        let v = vectors();
        assert!(v["draft"].as_str().unwrap().contains("cpace-21"));

        for c in v["prepend_len"].as_array().unwrap() {
            assert_eq!(prepend_len(&h(&c["input_hex"])), h(&c["output_hex"]));
        }
        let l = &v["lv_cat"];
        let parts: Vec<Vec<u8>> = l["inputs_hex"].as_array().unwrap().iter().map(h).collect();
        let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
        assert_eq!(lv_cat(&refs), h(&l["output_hex"]));

        for (name, f) in [
            (
                "transcript_ir",
                transcript_ir as fn(&[u8], &[u8], &[u8], &[u8]) -> Vec<u8>,
            ),
            ("transcript_oc", transcript_oc),
        ] {
            for c in v[name].as_array().unwrap() {
                let out = f(
                    &h(&c["Ya_hex"]),
                    &h(&c["ADa_hex"]),
                    &h(&c["Yb_hex"]),
                    &h(&c["ADb_hex"]),
                );
                assert_eq!(out, h(&c["output_hex"]), "{name}");
            }
        }

        let g = &v["calculate_generator"];
        let (prs, ci, sid) = (h(&g["PRS_hex"]), h(&g["CI_hex"]), h(&g["sid_hex"]));
        let gs = generator_string(
            &h(&g["DSI_hex"]),
            &prs,
            &ci,
            &sid,
            g["s_in_bytes"].as_u64().unwrap() as usize,
        );
        assert_eq!(gs, h(&g["generator_string_hex"]));
        assert_eq!(Sha512::digest(&gs).to_vec(), h(&g["hash_hex"]));
        let gpt = calculate_generator(&prs, &ci, &sid);
        assert_eq!(gpt.compress().to_bytes(), a32(&g["g_hex"]));

        let c = &v["cpace"];
        let ya = scalar_from_bytes(a32(&c["ya_hex"])).unwrap();
        let yb = scalar_from_bytes(a32(&c["yb_hex"])).unwrap();
        let (ya_pt, yb_pt) = (scalar_mult(&ya, &gpt), scalar_mult(&yb, &gpt));
        assert_eq!(ya_pt, a32(&c["Ya_hex"]));
        assert_eq!(yb_pt, a32(&c["Yb_hex"]));
        let k_a = scalar_mult_vfy(&ya, &yb_pt).unwrap();
        let k_b = scalar_mult_vfy(&yb, &ya_pt).unwrap();
        assert_eq!(*k_a, a32(&c["K_hex"]));
        assert_eq!(*k_b, a32(&c["K_check_hex"]));

        let (ada, adb) = (h(&c["ADa_hex"]), h(&c["ADb_hex"]));
        let t_ir = transcript_ir(&ya_pt, &ada, &yb_pt, &adb);
        assert_eq!(t_ir, h(&c["transcript_ir_hex"]));
        let mut inp = lv_cat(&[DSI_ISK, &sid, &*k_a]);
        inp.extend_from_slice(&t_ir);
        assert_eq!(inp, h(&c["isk_input_ir_hex"]));
        assert_eq!(isk(&sid, &k_a, &t_ir).to_vec(), h(&c["ISK_IR_hex"]));
        assert_eq!(isk(&sid, &k_b, &t_ir).to_vec(), h(&c["ISK_IR_hex"]));

        let t_oc = transcript_oc(&ya_pt, &ada, &yb_pt, &adb);
        assert_eq!(t_oc, h(&c["transcript_oc_hex"]));
        assert_eq!(isk(&sid, &k_a, &t_oc).to_vec(), h(&c["ISK_SY_hex"]));
        // Same ISK from B's view in symmetric mode (roles swapped).
        let t_oc_b = transcript_oc(&yb_pt, &adb, &ya_pt, &ada);
        assert_eq!(isk(&sid, &k_b, &t_oc_b).to_vec(), h(&c["ISK_SY_hex"]));

        let mut sid_in = b"CPaceSidOutput".to_vec();
        sid_in.extend_from_slice(&t_ir);
        assert_eq!(Sha512::digest(&sid_in).to_vec(), h(&c["sid_output_ir_hex"]));
        let mut sid_in = b"CPaceSidOutput".to_vec();
        sid_in.extend_from_slice(&t_oc);
        assert_eq!(Sha512::digest(&sid_in).to_vec(), h(&c["sid_output_oc_hex"]));

        let m = &v["scalar_mult_valid"];
        let s = scalar_from_bytes(a32(&m["s_hex"])).unwrap();
        let x = CompressedRistretto(a32(&m["X_hex"])).decompress().unwrap();
        assert_eq!(scalar_mult(&s, &x), a32(&m["result_hex"]));
        assert_eq!(
            *scalar_mult_vfy(&s, &a32(&m["X_hex"])).unwrap(),
            a32(&m["result_vfy_hex"])
        );

        let bad = &v["scalar_mult_vfy_invalid"];
        let s = scalar_from_bytes(a32(&bad["s_hex"])).unwrap();
        assert_eq!(
            scalar_mult_vfy(&s, &a32(&bad["Y_i1_hex"])),
            Err(CpaceError::InvalidPoint)
        );
        assert_eq!(
            scalar_mult_vfy(&s, &a32(&bad["Y_i2_hex"])),
            Err(CpaceError::Identity)
        );
    }

    #[test]
    fn sampled_scalars_are_nonzero_and_differ() {
        let a = sample_scalar().unwrap();
        let b = sample_scalar().unwrap();
        assert_ne!(*a, Scalar::ZERO);
        assert_ne!(*a, *b);
    }

    #[test]
    fn non_canonical_scalar_rejected() {
        assert_eq!(
            scalar_from_bytes([0xff; 32]),
            Err(CpaceError::InvalidScalar)
        );
    }
}
