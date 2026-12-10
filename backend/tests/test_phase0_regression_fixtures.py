import base64
import hashlib
import json
import os

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import HTTPException

from app.services.crypto_service import (
    compute_canonical_package_hash,
    validate_encrypted_package,
)
from app.services.zkp_service import (
    compute_field_hash,
    get_active_merkle_root,
    validate_curve_and_subgroup,
    verify_groth16_snarkjs,
)

FIXTURES_DIR = os.path.join(os.path.dirname(__file__), "fixtures")


def _load_fixture(filename: str) -> dict:
    with open(os.path.join(FIXTURES_DIR, filename), "r", encoding="utf-8") as f:
        return json.load(f)


def test_phase0_v0_package_fixture_decrypts_and_rejects_tamper():
    fixture = _load_fixture("v0_regression_package.json")
    package = fixture["package"]

    ok, err, iv, ct = validate_encrypted_package(package)
    assert ok is True, err
    assert compute_canonical_package_hash(package) == fixture["canonical_package_hash"]

    key = base64.b64decode(fixture["aes_key_b64"])
    aad = fixture["record_id"].encode("utf-8")
    plaintext = AESGCM(key).decrypt(iv, ct, aad)

    assert base64.b64encode(plaintext).decode("ascii") == fixture["plaintext_b64"]
    assert hashlib.sha256(plaintext).hexdigest() == fixture["plaintext_sha256"]

    tampered_ct = bytes([ct[0] ^ 0xFF]) + ct[1:]
    with pytest.raises(InvalidTag):
        AESGCM(key).decrypt(iv, tampered_ct, aad)

    with pytest.raises(InvalidTag):
        AESGCM(key).decrypt(iv, ct, b"wrong-record-aad")


def test_phase0_doctor_envelope_fixture_unwraps_and_rejects_wrong_key():
    pkg_fixture = _load_fixture("v0_regression_package.json")
    env_fixture = _load_fixture("v1_doctor_envelope_fixture.json")

    pub_der = base64.b64decode(env_fixture["recipient_public_key_spki_b64"])
    assert hashlib.sha256(pub_der).hexdigest() == env_fixture["recipient_key_fingerprint"]

    priv_der = base64.b64decode(env_fixture["test_only_private_key_pkcs8_der_b64"])
    priv_key = serialization.load_der_private_key(priv_der, password=None)
    wrapped_key = base64.b64decode(env_fixture["envelope"]["wrapped_key"])

    unwrapped_aes_key = priv_key.decrypt(
        wrapped_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    assert base64.b64encode(unwrapped_aes_key).decode("ascii") == pkg_fixture["aes_key_b64"]

    pkg = pkg_fixture["package"]
    decrypted = AESGCM(unwrapped_aes_key).decrypt(
        base64.b64decode(pkg["iv"]),
        base64.b64decode(pkg["ciphertext"]),
        pkg["record_id"].encode("utf-8"),
    )
    assert decrypted == base64.b64decode(pkg_fixture["plaintext_b64"])

    wrong_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with pytest.raises(ValueError):
        wrong_key.decrypt(
            wrapped_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )


def test_phase0_zkp_fixture_verifies_and_rejects_tamper():
    zkp_fixture = _load_fixture("v1_zkp_proof_fixture.json")
    proof = zkp_fixture["proof"]
    public_signals = zkp_fixture["public_signals"]

    assert zkp_fixture["merkle_root"] == get_active_merkle_root()
    assert public_signals[1] == zkp_fixture["merkle_root"]
    assert public_signals[2] == compute_field_hash(zkp_fixture["record_id"])
    assert public_signals[3] == compute_field_hash(zkp_fixture["doctor_id"])

    validate_curve_and_subgroup(proof, public_signals)
    verify_groth16_snarkjs(proof, public_signals)

    tampered_signals = list(public_signals)
    tampered_signals[2] = str(int(tampered_signals[2]) + 1)
    with pytest.raises(HTTPException) as exc:
        verify_groth16_snarkjs(proof, tampered_signals)
    assert exc.value.status_code == 403
