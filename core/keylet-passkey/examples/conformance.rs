//! Prints WebAuthn L3 JSON registration and authentication responses for fixed scenarios, for the
//! relying-party conformance harness in `tools/passkey-conformance`.

use keylet_passkey::{
    AAGUID, Caller, Ceremony, CreateRequest, client_data_hash, client_data_json, create, get,
};

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn b64(data: &[u8]) -> String {
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let n = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for i in 0..=chunk.len() {
            out.push(char::from(B64[((n >> (18 - 6 * i)) & 63) as usize]));
        }
    }
    out
}

fn uuid(b: &[u8; 16]) -> String {
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

fn random(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    getrandom::fill(&mut v).expect("random");
    v
}

struct Case<'a> {
    name: &'a str,
    rp_id: &'a str,
    origin: &'a str,
    algorithms: &'a [i64],
    user_handle: Vec<u8>,
    user_name: &'a str,
}

fn run(c: &Case) -> String {
    let caller = Caller::Web {
        origin: c.origin,
        top_origin: None,
        cross_origin_allowed: false,
    };
    let chal_create = random(32);
    let chal_get = random(32);
    let cdj_create = client_data_json(Ceremony::Create, &chal_create, &caller).expect("cdj");
    let req = CreateRequest {
        rp_id: c.rp_id,
        user_handle: &c.user_handle,
        user_name: c.user_name,
        user_display_name: c.user_name,
        algorithms: c.algorithms,
        client_data_hash: client_data_hash(&cdj_create),
        user_verified: true,
        user_verification_required: true,
    };
    let (passkey, reg) = create(&caller, &req, 1_700_000_000_000).expect("create");
    let cdj_get = client_data_json(Ceremony::Get, &chal_get, &caller).expect("cdj");
    let asr = get(
        &caller,
        c.rp_id,
        &passkey,
        client_data_hash(&cdj_get),
        true,
        true,
    )
    .expect("get");
    let id = b64(&reg.credential_id);
    format!(
        concat!(
            r#"{{"name":"{name}","rpId":"{rp}","origin":"{origin}","challengeCreate":"{cc}","#,
            r#""challengeGet":"{cg}","aaguid":"{aaguid}","registration":{{"id":"{id}","rawId":"{id}","#,
            r#""type":"public-key","authenticatorAttachment":"platform","clientExtensionResults":{{}},"#,
            r#""response":{{"clientDataJSON":"{rcd}","attestationObject":"{ao}","authenticatorData":"{rad}","#,
            r#""publicKey":"{pk}","publicKeyAlgorithm":{alg},"transports":["hybrid","internal"]}}}},"#,
            r#""authentication":{{"id":"{id}","rawId":"{id}","type":"public-key","#,
            r#""authenticatorAttachment":"platform","clientExtensionResults":{{}},"#,
            r#""response":{{"clientDataJSON":"{acd}","authenticatorData":"{aad}","signature":"{sig}","#,
            r#""userHandle":"{uh}"}}}}}}"#
        ),
        name = c.name,
        rp = c.rp_id,
        origin = c.origin,
        cc = b64(&chal_create),
        cg = b64(&chal_get),
        aaguid = uuid(&AAGUID),
        id = id,
        rcd = b64(cdj_create.as_bytes()),
        ao = b64(&reg.attestation_object),
        rad = b64(&reg.authenticator_data),
        pk = b64(&reg.public_key_spki_der),
        alg = reg.algorithm,
        acd = b64(cdj_get.as_bytes()),
        aad = b64(&asr.authenticator_data),
        sig = b64(&asr.signature),
        uh = b64(&asr.user_handle),
    )
}

fn main() {
    let cases = [
        Case {
            name: "es256-webauthn.io",
            rp_id: "webauthn.io",
            origin: "https://webauthn.io",
            algorithms: &[-7],
            user_handle: random(16),
            user_name: "alice",
        },
        Case {
            name: "eddsa-webauthn.io",
            rp_id: "webauthn.io",
            origin: "https://webauthn.io",
            algorithms: &[-8, -7],
            user_handle: random(16),
            user_name: "alice",
        },
        Case {
            name: "es256-subdomain-origin",
            rp_id: "example.co.uk",
            origin: "https://login.example.co.uk",
            algorithms: &[-7],
            user_handle: random(16),
            user_name: "alice",
        },
        Case {
            name: "es256-64byte-handle-unicode-name",
            rp_id: "webauthn.io",
            origin: "https://webauthn.io",
            algorithms: &[-7],
            user_handle: random(64),
            user_name: "Zoë 测试",
        },
    ];
    let body: Vec<String> = cases.iter().map(run).collect();
    println!("[{}]", body.join(","));
}
