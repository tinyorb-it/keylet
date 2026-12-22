"""Verifies Keylet's output with py_webauthn. Usage: python verify.py cases.json"""
import base64
import copy
import json
import sys

from webauthn import verify_authentication_response, verify_registration_response
from webauthn.helpers.structs import CredentialDeviceType


def b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def check(c: dict) -> None:
    reg = verify_registration_response(
        credential=c["registration"],
        expected_challenge=b64d(c["challengeCreate"]),
        expected_origin=c["origin"],
        expected_rp_id=c["rpId"],
        require_user_verification=True,
    )
    assert str(getattr(reg.fmt, "value", reg.fmt)) == "none", f"fmt {reg.fmt}"
    assert reg.aaguid == c["aaguid"], f"aaguid {reg.aaguid}"
    assert reg.user_verified is True
    assert reg.credential_device_type == CredentialDeviceType.MULTI_DEVICE
    assert reg.credential_backed_up is True

    def auth(cred: dict):
        return verify_authentication_response(
            credential=cred,
            expected_challenge=b64d(c["challengeGet"]),
            expected_rp_id=c["rpId"],
            expected_origin=c["origin"],
            credential_public_key=reg.credential_public_key,
            credential_current_sign_count=0,
            require_user_verification=True,
        )

    a = auth(c["authentication"])
    assert a.user_verified is True
    assert a.credential_device_type == CredentialDeviceType.MULTI_DEVICE
    assert a.credential_backed_up is True

    bad = copy.deepcopy(c["authentication"])
    sig = bytearray(b64d(bad["response"]["signature"]))
    sig[-1] ^= 1
    bad["response"]["signature"] = b64e(bytes(sig))
    try:
        auth(bad)
    except Exception:
        return
    raise AssertionError("tampered signature was accepted")


failures = 0
with open(sys.argv[1]) as f:
    cases = json.load(f)
for case in cases:
    try:
        check(case)
        print(f"PASS py_webauthn {case['name']}")
    except Exception as e:  # noqa: BLE001
        failures += 1
        print(f"FAIL py_webauthn {case['name']}: {type(e).__name__}: {e}")
sys.exit(1 if failures else 0)
