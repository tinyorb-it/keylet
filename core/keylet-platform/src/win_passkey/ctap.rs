//! CTAP2 bridge for the Windows plugin authenticator.
//!
//! Windows hands the plugin a CTAP2 request (`authenticatorMakeCredential` or
//! `authenticatorGetAssertion`, CBOR, with or without the leading command byte) and expects the
//! CTAP2 response CBOR back. This module parses and encodes those with `tuck-cbor` and routes
//! them to a [`PasskeyBackend`], which the app implements over `TuckVault::passkey_register` /
//! `passkey_assert`. The authenticator data, attestation and signature are built by
//! `tuck-passkey`; nothing is duplicated here.
//!
//! Mapping to `tuck-ffi`:
//! - [`MakeCredentialRequest`] -> `PasskeyCreateInput` (`user_handle` = `user_id`,
//!   `user_verification_required` = `user_verification`, `user_verified` is decided by the
//!   backend after it has unlocked/verified). Caller is `PasskeyCaller::OsVerified`: Windows has
//!   already checked the RP ID against the calling origin.
//! - [`GetAssertionRequest`] -> `passkey_candidates` (allow list) then `passkey_assert`.
//! - `PasskeyRegistration` / `PasskeyAssertion` -> the response structs here.
//!
//! `tuck-cbor` only accepts deterministic CBOR. CTAP2 canonical form differs from it only for
//! text map keys longer than 23 bytes, which these requests do not use at the top level.

use std::fmt;
use tuck_cbor::{Value, decode, encode};

/// A window handle (`HWND`) as an integer, so the trait is the same on every OS.
pub type Hwnd = isize;

/// The Keylet authenticator AAGUID, same as `tuck_passkey::AAGUID` (checked by a test).
pub const AAGUID: [u8; 16] = [
    0x3d, 0x2d, 0xb9, 0x78, 0xcf, 0x99, 0x47, 0x98, 0xa0, 0x99, 0x0e, 0x3b, 0xd5, 0xf4, 0x17, 0xfc,
];

const CMD_MAKE_CREDENTIAL: u8 = 0x01;
const CMD_GET_ASSERTION: u8 = 0x02;
const MAX_LIST: usize = 256;

/// Why a request failed. Maps to a CTAP2 status byte ([`CtapError::status`]). No secrets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CtapError {
    /// The request is not valid CBOR (0x12).
    #[error("invalid CBOR")]
    InvalidCbor,
    /// A required field is missing (0x14).
    #[error("missing parameter")]
    MissingParameter,
    /// A field has the wrong type or size (0x11).
    #[error("invalid parameter")]
    InvalidParameter,
    /// No offered algorithm is supported (0x26).
    #[error("unsupported algorithm")]
    UnsupportedAlgorithm,
    /// A credential in the exclude list already exists (0x19).
    #[error("credential excluded")]
    CredentialExcluded,
    /// No passkey matches the request (0x2E).
    #[error("no credentials")]
    NoCredentials,
    /// The user refused or cancelled (0x27).
    #[error("operation denied")]
    OperationDenied,
    /// The user did not respond in time (0x2F).
    #[error("user action timeout")]
    UserActionTimeout,
    /// The vault is locked and could not be unlocked (0x32 PIN required is the nearest code; 0x27 is used on the wire).
    #[error("vault locked")]
    Locked,
    /// Anything else (0x7F).
    #[error("other error")]
    Other,
}

impl CtapError {
    /// The CTAP2 status byte.
    #[must_use]
    pub fn status(self) -> u8 {
        match self {
            Self::InvalidCbor => 0x12,
            Self::MissingParameter => 0x14,
            Self::InvalidParameter => 0x11,
            Self::UnsupportedAlgorithm => 0x26,
            Self::CredentialExcluded => 0x19,
            Self::NoCredentials => 0x2E,
            Self::OperationDenied | Self::Locked => 0x27,
            Self::UserActionTimeout => 0x2F,
            Self::Other => 0x7F,
        }
    }
}

impl From<tuck_cbor::CborError> for CtapError {
    fn from(_: tuck_cbor::CborError) -> Self {
        Self::InvalidCbor
    }
}

pub type Result<T> = std::result::Result<T, CtapError>;

/// A parsed `authenticatorMakeCredential` request.
#[derive(Clone, PartialEq, Eq)]
pub struct MakeCredentialRequest {
    /// SHA-256 of the client data JSON (exactly 32 bytes).
    pub client_data_hash: Vec<u8>,
    pub rp_id: String,
    pub rp_name: String,
    /// The user handle.
    pub user_id: Vec<u8>,
    pub user_name: String,
    pub user_display_name: String,
    /// COSE algorithm ids in the relying party's order.
    pub algorithms: Vec<i64>,
    /// Credential ids that must not be registered again.
    pub exclude_credentials: Vec<Vec<u8>>,
    /// `options.rk`.
    pub resident_key: bool,
    /// `options.uv`: the relying party requires user verification.
    pub user_verification: bool,
}

impl fmt::Debug for MakeCredentialRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MakeCredentialRequest")
            .field("rp_id", &self.rp_id)
            .finish_non_exhaustive()
    }
}

/// A parsed `authenticatorGetAssertion` request.
#[derive(Clone, PartialEq, Eq)]
pub struct GetAssertionRequest {
    pub rp_id: String,
    /// SHA-256 of the client data JSON (exactly 32 bytes).
    pub client_data_hash: Vec<u8>,
    /// Credential ids the relying party accepts; empty means any.
    pub allow_credentials: Vec<Vec<u8>>,
    /// `options.uv`.
    pub user_verification: bool,
}

impl fmt::Debug for GetAssertionRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GetAssertionRequest")
            .field("rp_id", &self.rp_id)
            .finish_non_exhaustive()
    }
}

/// What a backend returns for a registration (maps from `PasskeyRegistration`).
#[derive(Clone, PartialEq, Eq)]
pub struct MakeCredentialResponse {
    pub credential_id: Vec<u8>,
    /// Authenticator data with attested credential data.
    pub authenticator_data: Vec<u8>,
    /// WebAuthn attestation object CBOR `{"fmt","attStmt","authData"}`.
    pub attestation_object: Vec<u8>,
}

impl fmt::Debug for MakeCredentialResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MakeCredentialResponse")
            .finish_non_exhaustive()
    }
}

/// What a backend returns for an assertion (maps from `PasskeyAssertion`).
#[derive(Clone, PartialEq, Eq)]
pub struct GetAssertionResponse {
    pub credential_id: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub signature: Vec<u8>,
    pub user_handle: Vec<u8>,
}

impl fmt::Debug for GetAssertionResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GetAssertionResponse")
            .finish_non_exhaustive()
    }
}

/// Credential metadata pushed to Windows so it can list passkeys. Never a key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialMeta {
    pub rp_id: String,
    /// The RP's user handle. Windows requires it (`pbUserId`).
    pub user_id: Vec<u8>,
    pub user_name: String,
    pub user_display_name: String,
    pub credential_id: Vec<u8>,
}

/// The vault side of the plugin. The app implements it over `tuck-ffi`:
/// `make_credential` -> `passkey_register(PasskeyCaller::OsVerified, ..)`, `get_assertion` ->
/// `passkey_candidates` + a picker + `passkey_assert`. Methods run on COM worker threads and may
/// block (unlock UI, Windows Hello). Return [`CtapError::OperationDenied`] when the user cancels.
pub trait PasskeyBackend: Send + Sync {
    /// Creates a passkey. `hwnd` is the Windows dialog to parent any UI to.
    ///
    /// # Errors
    /// A [`CtapError`], mapped to an `HRESULT` by the COM layer.
    fn make_credential(
        &self,
        req: MakeCredentialRequest,
        hwnd: Hwnd,
    ) -> Result<MakeCredentialResponse>;

    /// Signs an assertion.
    ///
    /// # Errors
    /// A [`CtapError`], mapped to an `HRESULT` by the COM layer.
    fn get_assertion(&self, req: GetAssertionRequest, hwnd: Hwnd) -> Result<GetAssertionResponse>;

    /// Whether the vault is locked right now (reported through `GetLockStatus`).
    fn is_locked(&self) -> bool;
}

fn map_get(m: &[(Value, Value)], key: i128) -> Option<&Value> {
    m.iter()
        .find(|(k, _)| *k == Value::Int(key))
        .map(|(_, v)| v)
}

fn text_get<'a>(m: &'a [(Value, Value)], key: &str) -> Option<&'a Value> {
    m.iter()
        .find(|(k, _)| matches!(k, Value::Text(t) if t == key))
        .map(|(_, v)| v)
}

fn as_map(v: &Value) -> Result<&[(Value, Value)]> {
    match v {
        Value::Map(m) => Ok(m),
        _ => Err(CtapError::InvalidParameter),
    }
}

fn as_text(v: &Value) -> Result<String> {
    match v {
        Value::Text(t) => Ok(t.clone()),
        _ => Err(CtapError::InvalidParameter),
    }
}

fn as_bytes(v: &Value) -> Result<Vec<u8>> {
    match v {
        Value::Bytes(b) => Ok(b.clone()),
        _ => Err(CtapError::InvalidParameter),
    }
}

fn hash_of(v: &Value) -> Result<Vec<u8>> {
    let b = as_bytes(v)?;
    if b.len() == 32 {
        Ok(b)
    } else {
        Err(CtapError::InvalidParameter)
    }
}

/// Descriptor list (`[{"type":"public-key","id":bytes}]`) to credential ids. Non-public-key
/// entries are skipped.
fn descriptor_ids(v: &Value) -> Result<Vec<Vec<u8>>> {
    let Value::Array(a) = v else {
        return Err(CtapError::InvalidParameter);
    };
    if a.len() > MAX_LIST {
        return Err(CtapError::InvalidParameter);
    }
    let mut out = Vec::new();
    for d in a {
        let m = as_map(d)?;
        if let Some(t) = text_get(m, "type")
            && as_text(t)? != "public-key"
        {
            continue;
        }
        out.push(as_bytes(
            text_get(m, "id").ok_or(CtapError::MissingParameter)?,
        )?);
    }
    Ok(out)
}

fn option(opts: Option<&Value>, name: &str) -> Result<Option<bool>> {
    let Some(o) = opts else { return Ok(None) };
    match text_get(as_map(o)?, name) {
        None => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(CtapError::InvalidParameter),
    }
}

/// Decodes the request body, accepting an optional leading command byte.
fn decode_request(bytes: &[u8], cmd: u8) -> Result<Vec<(Value, Value)>> {
    let body = match bytes.first() {
        Some(&c) if c == cmd => &bytes[1..],
        _ => bytes,
    };
    match decode(body)? {
        Value::Map(m) => Ok(m),
        _ => Err(CtapError::InvalidCbor),
    }
}

/// Parses `authenticatorMakeCredential` (CTAP 2.1 §6.1). Unknown keys are ignored.
///
/// # Errors
/// [`CtapError`] for malformed CBOR, missing or ill-typed fields, or no usable algorithm.
pub fn parse_make_credential(bytes: &[u8]) -> Result<MakeCredentialRequest> {
    let m = decode_request(bytes, CMD_MAKE_CREDENTIAL)?;
    let client_data_hash = hash_of(map_get(&m, 1).ok_or(CtapError::MissingParameter)?)?;
    let rp = as_map(map_get(&m, 2).ok_or(CtapError::MissingParameter)?)?;
    let rp_id = as_text(text_get(rp, "id").ok_or(CtapError::MissingParameter)?)?;
    let rp_name = text_get(rp, "name")
        .map(as_text)
        .transpose()?
        .unwrap_or_default();
    let user = as_map(map_get(&m, 3).ok_or(CtapError::MissingParameter)?)?;
    let user_id = as_bytes(text_get(user, "id").ok_or(CtapError::MissingParameter)?)?;
    if user_id.is_empty() || user_id.len() > 64 {
        return Err(CtapError::InvalidParameter);
    }
    let user_name = text_get(user, "name")
        .map(as_text)
        .transpose()?
        .unwrap_or_default();
    let user_display_name = text_get(user, "displayName")
        .map(as_text)
        .transpose()?
        .unwrap_or_default();
    let Value::Array(params) = map_get(&m, 4).ok_or(CtapError::MissingParameter)? else {
        return Err(CtapError::InvalidParameter);
    };
    if params.len() > MAX_LIST {
        return Err(CtapError::InvalidParameter);
    }
    let mut algorithms = Vec::new();
    for p in params {
        let pm = as_map(p)?;
        if let Some(t) = text_get(pm, "type")
            && as_text(t)? != "public-key"
        {
            continue;
        }
        match text_get(pm, "alg").ok_or(CtapError::MissingParameter)? {
            Value::Int(a) => {
                algorithms.push(i64::try_from(*a).map_err(|_| CtapError::InvalidParameter)?)
            }
            _ => return Err(CtapError::InvalidParameter),
        }
    }
    if algorithms.is_empty() {
        return Err(CtapError::UnsupportedAlgorithm);
    }
    let exclude_credentials = map_get(&m, 5)
        .map(descriptor_ids)
        .transpose()?
        .unwrap_or_default();
    let opts = map_get(&m, 7);
    Ok(MakeCredentialRequest {
        client_data_hash,
        rp_id,
        rp_name,
        user_id,
        user_name,
        user_display_name,
        algorithms,
        exclude_credentials,
        resident_key: option(opts, "rk")?.unwrap_or(false),
        user_verification: option(opts, "uv")?.unwrap_or(false),
    })
}

/// Parses `authenticatorGetAssertion` (CTAP 2.1 §6.2). Unknown keys are ignored.
///
/// # Errors
/// [`CtapError`] for malformed CBOR or missing or ill-typed fields.
pub fn parse_get_assertion(bytes: &[u8]) -> Result<GetAssertionRequest> {
    let m = decode_request(bytes, CMD_GET_ASSERTION)?;
    let rp_id = as_text(map_get(&m, 1).ok_or(CtapError::MissingParameter)?)?;
    let client_data_hash = hash_of(map_get(&m, 2).ok_or(CtapError::MissingParameter)?)?;
    let allow_credentials = map_get(&m, 3)
        .map(descriptor_ids)
        .transpose()?
        .unwrap_or_default();
    Ok(GetAssertionRequest {
        rp_id,
        client_data_hash,
        allow_credentials,
        user_verification: option(map_get(&m, 5), "uv")?.unwrap_or(false),
    })
}

fn int_map(entries: Vec<(i128, Value)>) -> Value {
    Value::Map(
        entries
            .into_iter()
            .map(|(k, v)| (Value::Int(k), v))
            .collect(),
    )
}

/// Encodes the `authenticatorMakeCredential` response `{1: fmt, 2: authData, 3: attStmt}`.
/// The attestation object from `tuck-passkey` is re-keyed from its WebAuthn text form.
///
/// # Errors
/// [`CtapError::Other`] if the backend's attestation object is not the expected map.
pub fn encode_make_credential_response(r: &MakeCredentialResponse) -> Result<Vec<u8>> {
    let att = decode(&r.attestation_object).map_err(|_| CtapError::Other)?;
    let m = as_map(&att).map_err(|_| CtapError::Other)?;
    let fmt = text_get(m, "fmt").cloned().ok_or(CtapError::Other)?;
    let stmt = text_get(m, "attStmt").cloned().ok_or(CtapError::Other)?;
    Ok(encode(&int_map(vec![
        (1, fmt),
        (2, Value::Bytes(r.authenticator_data.clone())),
        (3, stmt),
    ])))
}

/// Encodes the `authenticatorGetAssertion` response
/// `{1: credential, 2: authData, 3: signature, 4: {id: userHandle}}`. Key 4 is left out when
/// the user handle is empty.
#[must_use]
pub fn encode_get_assertion_response(r: &GetAssertionResponse) -> Vec<u8> {
    let cred = Value::Map(vec![
        (
            Value::Text("id".into()),
            Value::Bytes(r.credential_id.clone()),
        ),
        (Value::Text("type".into()), Value::Text("public-key".into())),
    ]);
    let mut e = vec![
        (1, cred),
        (2, Value::Bytes(r.authenticator_data.clone())),
        (3, Value::Bytes(r.signature.clone())),
    ];
    if !r.user_handle.is_empty() {
        e.push((
            4,
            Value::Map(vec![(
                Value::Text("id".into()),
                Value::Bytes(r.user_handle.clone()),
            )]),
        ));
    }
    encode(&int_map(e))
}

/// Parse, call the backend, encode: `authenticatorMakeCredential`.
///
/// # Errors
/// Parse errors or whatever the backend returns.
pub fn handle_make_credential(
    backend: &dyn PasskeyBackend,
    hwnd: Hwnd,
    request: &[u8],
) -> Result<Vec<u8>> {
    let req = parse_make_credential(request)?;
    encode_make_credential_response(&backend.make_credential(req, hwnd)?)
}

/// Parse, call the backend, encode: `authenticatorGetAssertion`.
///
/// # Errors
/// Parse errors or whatever the backend returns.
pub fn handle_get_assertion(
    backend: &dyn PasskeyBackend,
    hwnd: Hwnd,
    request: &[u8],
) -> Result<Vec<u8>> {
    let req = parse_get_assertion(request)?;
    Ok(encode_get_assertion_response(
        &backend.get_assertion(req, hwnd)?,
    ))
}

/// The `authenticatorGetInfo` CBOR registered with Windows
/// (`WEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_OPTIONS.pbAuthenticatorInfo`): FIDO 2.0/2.1, our AAGUID,
/// resident keys and user verification, ES256 and EdDSA, `internal` transport.
#[must_use]
pub fn authenticator_info() -> Vec<u8> {
    let t = |s: &str| Value::Text(s.into());
    let alg = |a: i128| {
        Value::Map(vec![
            (t("alg"), Value::Int(a)),
            (t("type"), t("public-key")),
        ])
    };
    encode(&int_map(vec![
        (1, Value::Array(vec![t("FIDO_2_0"), t("FIDO_2_1")])),
        (3, Value::Bytes(AAGUID.to_vec())),
        (
            4,
            Value::Map(vec![
                (t("rk"), Value::Bool(true)),
                (t("up"), Value::Bool(true)),
                (t("uv"), Value::Bool(true)),
            ]),
        ),
        (9, Value::Array(vec![t("internal")])),
        (10, Value::Array(vec![alg(-7), alg(-8)])),
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(s: &str) -> Value {
        Value::Text(s.into())
    }

    fn make_req() -> Vec<u8> {
        encode(&int_map(vec![
            (1, Value::Bytes(vec![7; 32])),
            (
                2,
                Value::Map(vec![(t("id"), t("example.com")), (t("name"), t("Example"))]),
            ),
            (
                3,
                Value::Map(vec![
                    (t("id"), Value::Bytes(vec![1, 2, 3])),
                    (t("name"), t("ann")),
                    (t("displayName"), t("Ann A")),
                ]),
            ),
            (
                4,
                Value::Array(vec![
                    Value::Map(vec![
                        (t("alg"), Value::Int(-257)),
                        (t("type"), t("public-key")),
                    ]),
                    Value::Map(vec![
                        (t("alg"), Value::Int(-7)),
                        (t("type"), t("public-key")),
                    ]),
                ]),
            ),
            (
                5,
                Value::Array(vec![Value::Map(vec![
                    (t("id"), Value::Bytes(vec![9; 16])),
                    (t("type"), t("public-key")),
                ])]),
            ),
            (6, Value::Map(vec![(t("hmac-secret"), Value::Bool(true))])),
            (
                7,
                Value::Map(vec![
                    (t("rk"), Value::Bool(true)),
                    (t("uv"), Value::Bool(true)),
                ]),
            ),
            (8, Value::Bytes(vec![0; 32])),
            (9, Value::Int(2)),
            (99, t("unknown")),
        ]))
    }

    #[test]
    fn make_credential_parses_and_ignores_unknown() {
        let r = parse_make_credential(&make_req()).unwrap();
        assert_eq!(r.rp_id, "example.com");
        assert_eq!(r.rp_name, "Example");
        assert_eq!(r.user_id, vec![1, 2, 3]);
        assert_eq!(r.user_name, "ann");
        assert_eq!(r.user_display_name, "Ann A");
        assert_eq!(r.algorithms, vec![-257, -7]);
        assert_eq!(r.exclude_credentials, vec![vec![9; 16]]);
        assert!(r.resident_key && r.user_verification);
        assert_eq!(r.client_data_hash, vec![7; 32]);
    }

    #[test]
    fn leading_command_byte_is_accepted() {
        let mut b = vec![CMD_MAKE_CREDENTIAL];
        b.extend(make_req());
        assert_eq!(parse_make_credential(&b).unwrap().rp_id, "example.com");
    }

    #[test]
    fn make_credential_rejects_bad_input() {
        assert_eq!(parse_make_credential(&[]), Err(CtapError::InvalidCbor));
        assert_eq!(
            parse_make_credential(&[0xff, 0x00]),
            Err(CtapError::InvalidCbor)
        );
        assert_eq!(
            parse_make_credential(&encode(&Value::Array(vec![]))),
            Err(CtapError::InvalidCbor)
        );
        // Missing rp.
        let no_rp = encode(&int_map(vec![(1, Value::Bytes(vec![0; 32]))]));
        assert_eq!(
            parse_make_credential(&no_rp),
            Err(CtapError::MissingParameter)
        );
        // Short hash.
        let m = decode(&make_req()).unwrap();
        let Value::Map(mut m) = m else { unreachable!() };
        m[0].1 = Value::Bytes(vec![0; 31]);
        assert_eq!(
            parse_make_credential(&encode(&Value::Map(m))),
            Err(CtapError::InvalidParameter)
        );
        // Truncated.
        let b = make_req();
        assert_eq!(
            parse_make_credential(&b[..b.len() - 3]),
            Err(CtapError::InvalidCbor)
        );
    }

    #[test]
    fn make_credential_needs_an_algorithm() {
        let mut m = match decode(&make_req()).unwrap() {
            Value::Map(m) => m,
            _ => unreachable!(),
        };
        m.iter_mut().find(|(k, _)| *k == Value::Int(4)).unwrap().1 = Value::Array(vec![]);
        assert_eq!(
            parse_make_credential(&encode(&Value::Map(m))),
            Err(CtapError::UnsupportedAlgorithm)
        );
    }

    fn assert_req() -> Vec<u8> {
        encode(&int_map(vec![
            (1, t("example.com")),
            (2, Value::Bytes(vec![5; 32])),
            (
                3,
                Value::Array(vec![
                    Value::Map(vec![
                        (t("id"), Value::Bytes(vec![1; 8])),
                        (t("type"), t("public-key")),
                    ]),
                    Value::Map(vec![
                        (t("id"), Value::Bytes(vec![2; 8])),
                        (t("type"), t("other")),
                    ]),
                ]),
            ),
            (4, Value::Map(vec![])),
            (
                5,
                Value::Map(vec![
                    (t("up"), Value::Bool(true)),
                    (t("uv"), Value::Bool(true)),
                ]),
            ),
            (6, Value::Bytes(vec![])),
        ]))
    }

    #[test]
    fn get_assertion_parses() {
        let r = parse_get_assertion(&assert_req()).unwrap();
        assert_eq!(r.rp_id, "example.com");
        assert_eq!(r.client_data_hash, vec![5; 32]);
        assert_eq!(r.allow_credentials, vec![vec![1; 8]]);
        assert!(r.user_verification);
        let mut b = vec![CMD_GET_ASSERTION];
        b.extend(assert_req());
        assert_eq!(parse_get_assertion(&b).unwrap(), r);
    }

    #[test]
    fn get_assertion_empty_allow_list_and_errors() {
        let b = encode(&int_map(vec![
            (1, t("a.com")),
            (2, Value::Bytes(vec![0; 32])),
        ]));
        let r = parse_get_assertion(&b).unwrap();
        assert!(r.allow_credentials.is_empty() && !r.user_verification);
        assert_eq!(
            parse_get_assertion(&encode(&int_map(vec![(1, t("a.com"))]))),
            Err(CtapError::MissingParameter)
        );
        assert_eq!(
            parse_get_assertion(&encode(&int_map(vec![
                (1, Value::Int(3)),
                (2, Value::Bytes(vec![0; 32]))
            ]))),
            Err(CtapError::InvalidParameter)
        );
        assert_eq!(parse_get_assertion(&[0x01]), Err(CtapError::InvalidCbor));
    }

    #[test]
    fn make_credential_response_round_trips() {
        let att = encode(&Value::Map(vec![
            (t("fmt"), t("none")),
            (t("attStmt"), Value::Map(vec![])),
            (t("authData"), Value::Bytes(vec![1, 2, 3])),
        ]));
        let r = MakeCredentialResponse {
            credential_id: vec![4],
            authenticator_data: vec![1, 2, 3],
            attestation_object: att,
        };
        let out = encode_make_credential_response(&r).unwrap();
        let Value::Map(m) = decode(&out).unwrap() else {
            panic!()
        };
        assert_eq!(map_get(&m, 1), Some(&t("none")));
        assert_eq!(map_get(&m, 2), Some(&Value::Bytes(vec![1, 2, 3])));
        assert_eq!(map_get(&m, 3), Some(&Value::Map(vec![])));
        let bad = MakeCredentialResponse {
            attestation_object: vec![0xff],
            ..r
        };
        assert_eq!(encode_make_credential_response(&bad), Err(CtapError::Other));
    }

    #[test]
    fn get_assertion_response_round_trips() {
        let r = GetAssertionResponse {
            credential_id: vec![1; 4],
            authenticator_data: vec![2; 37],
            signature: vec![3; 70],
            user_handle: vec![9],
        };
        let Value::Map(m) = decode(&encode_get_assertion_response(&r)).unwrap() else {
            panic!()
        };
        let Some(Value::Map(c)) = map_get(&m, 1) else {
            panic!()
        };
        assert_eq!(text_get(c, "id"), Some(&Value::Bytes(vec![1; 4])));
        assert_eq!(text_get(c, "type"), Some(&t("public-key")));
        assert_eq!(map_get(&m, 2), Some(&Value::Bytes(vec![2; 37])));
        assert_eq!(map_get(&m, 3), Some(&Value::Bytes(vec![3; 70])));
        assert!(map_get(&m, 4).is_some());
        let none = GetAssertionResponse {
            user_handle: vec![],
            ..r
        };
        let Value::Map(m) = decode(&encode_get_assertion_response(&none)).unwrap() else {
            panic!()
        };
        assert!(map_get(&m, 4).is_none());
    }

    struct Fake {
        locked: bool,
    }
    impl PasskeyBackend for Fake {
        fn make_credential(
            &self,
            req: MakeCredentialRequest,
            hwnd: Hwnd,
        ) -> Result<MakeCredentialResponse> {
            assert_eq!(hwnd, 42);
            if req.rp_id != "example.com" {
                return Err(CtapError::OperationDenied);
            }
            Ok(MakeCredentialResponse {
                credential_id: vec![1],
                authenticator_data: vec![2],
                attestation_object: encode(&Value::Map(vec![
                    (t("fmt"), t("none")),
                    (t("attStmt"), Value::Map(vec![])),
                    (t("authData"), Value::Bytes(vec![2])),
                ])),
            })
        }
        fn get_assertion(&self, req: GetAssertionRequest, _: Hwnd) -> Result<GetAssertionResponse> {
            if req.allow_credentials.is_empty() {
                return Err(CtapError::NoCredentials);
            }
            Ok(GetAssertionResponse {
                credential_id: vec![1],
                authenticator_data: vec![2],
                signature: vec![3],
                user_handle: vec![],
            })
        }
        fn is_locked(&self) -> bool {
            self.locked
        }
    }

    #[test]
    fn handlers_route_to_backend() {
        let b = Fake { locked: true };
        assert!(b.is_locked());
        assert!(handle_make_credential(&b, 42, &make_req()).is_ok());
        assert!(handle_get_assertion(&b, 42, &assert_req()).is_ok());
        assert_eq!(
            handle_make_credential(&b, 42, &[0xa0]),
            Err(CtapError::MissingParameter)
        );
        let none = encode(&int_map(vec![
            (1, t("a.com")),
            (2, Value::Bytes(vec![0; 32])),
        ]));
        assert_eq!(
            handle_get_assertion(&b, 42, &none),
            Err(CtapError::NoCredentials)
        );
        assert_eq!(CtapError::NoCredentials.status(), 0x2E);
    }

    #[test]
    fn authenticator_info_is_valid_and_uses_our_aaguid() {
        assert_eq!(AAGUID, tuck_passkey::AAGUID);
        let Value::Map(m) = decode(&authenticator_info()).unwrap() else {
            panic!()
        };
        assert_eq!(map_get(&m, 3), Some(&Value::Bytes(AAGUID.to_vec())));
    }
}
