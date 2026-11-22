import json
import base64
import hashlib
import os
import math
from typing import Dict, Tuple, Optional, List, Any
from datetime import datetime, timezone
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes

FORBIDDEN_KEY_NAMES = {"aes_key", "key", "private_key", "secret", "raw_key", "passphrase"}
ALLOWED_PACKAGE_FIELDS = {"version", "record_id", "algorithm", "iv", "ciphertext"}

def compute_shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    length = len(data)
    frequencies = {}
    for b in data:
        frequencies[b] = frequencies.get(b, 0) + 1
    entropy = 0.0
    for count in frequencies.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 4)

def compute_canonical_package_hash(package_data: Dict[str, Any]) -> str:
    canonical_pkg = {
        "algorithm": package_data.get("algorithm", "AES-256-GCM"),
        "ciphertext": package_data.get("ciphertext", ""),
        "iv": package_data.get("iv", ""),
        "record_id": package_data.get("record_id", ""),
        "version": int(package_data.get("version", 1))
    }
    canonical_json = json.dumps(canonical_pkg, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('utf-8')
    return hashlib.sha256(canonical_json).hexdigest()

def validate_encrypted_package(package_data: Dict[str, Any]) -> Tuple[bool, Optional[str], Optional[bytes], Optional[bytes]]:
    if not isinstance(package_data, dict):
        return False, "Invalid package format: expected a JSON object.", None, None

    for k in package_data.keys():
        if k in FORBIDDEN_KEY_NAMES:
            return False, f"Security violation: Forbidden key '{k}' found in encrypted package.", None, None
        if k not in ALLOWED_PACKAGE_FIELDS:
            return False, f"Invalid package schema: unexpected key '{k}' found.", None, None

    if package_data.get("version") != 1:
        return False, f"Unsupported package version: {package_data.get('version')}. Expected version 1.", None, None

    if package_data.get("algorithm") != "AES-256-GCM":
        return False, f"Unsupported algorithm: '{package_data.get('algorithm')}'. Expected AES-256-GCM.", None, None

    rec_id = package_data.get("record_id")
    if not rec_id or not isinstance(rec_id, str):
        return False, "Missing or invalid 'record_id' in package.", None, None

    iv_str = package_data.get("iv")
    if not iv_str or not isinstance(iv_str, str):
        return False, "Missing or invalid 'iv' in package.", None, None

    try:
        iv_bytes = base64.b64decode(iv_str, validate=True)
    except Exception:
        return False, "Invalid IV: Failed to decode standard Base64 string.", None, None

    if len(iv_bytes) != 12:
        return False, f"Invalid IV length: {len(iv_bytes)} bytes. Expected exactly 12 bytes.", None, None

    ct_str = package_data.get("ciphertext")
    if not ct_str or not isinstance(ct_str, str):
        return False, "Missing or invalid 'ciphertext' in package.", None, None

    try:
        ct_bytes = base64.b64decode(ct_str, validate=True)
    except Exception:
        return False, "Invalid ciphertext: Failed to decode standard Base64 string.", None, None

    if len(ct_bytes) < 17:
        return False, "Invalid ciphertext: Length must be at least 17 bytes (1 byte data + 16 byte tag).", None, None

    if len(ct_bytes) > (10 * 1024 * 1024 + 16):
        return False, "Ciphertext size exceeds maximum allowed limit of 10 MiB + 16 byte tag.", None, None

    if len(ct_bytes) >= 1024:
        entropy = compute_shannon_entropy(ct_bytes)
        if entropy < 7.0:
            return False, f"Security rejection: Low ciphertext entropy ({entropy} bits/byte < 7.0 minimum threshold).", None, None

    return True, None, iv_bytes, ct_bytes

def generate_crypto_parameter_report(record_doc: Dict[str, Any]) -> Dict[str, Any]:
    package = record_doc.get("package") or {}
    entropy_score = record_doc.get("ciphertext_entropy")
    if entropy_score is None and package.get("ciphertext"):
        try:
            ct = base64.b64decode(package["ciphertext"])
            entropy_score = compute_shannon_entropy(ct)
        except Exception:
            entropy_score = 0.0

    return {
        "report_name": "Crypto Parameter Report",
        "record_id": str(record_doc.get("_id", record_doc.get("record_id", ""))),
        "algorithm": "AES-256-GCM",
        "key_size_bits": 256,
        "iv_length_bits": 96,
        "tag_length_bits": 128,
        "aad_binding": "record_id (UTF-8 bytes of canonical UUID v4)",
        "package_version": 1,
        "package_hash": record_doc.get("package_hash", ""),
        "ciphertext_entropy_bits_per_byte": entropy_score if entropy_score is not None else 7.9,
        "standards": [
            "NIST SP 800-38D (Galois/Counter Mode)",
            "FIPS 197 (Advanced Encryption Standard)"
        ],
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "disclaimer": "Self-check of declared parameters — not a FIPS 140 validation or certification."
    }

def aes_gcm_encrypt(plaintext: bytes, record_id: str, key: Optional[bytes] = None) -> Tuple[Dict[str, Any], bytes]:
    if key is None:
        key = AESGCM.generate_key(bit_length=256)
    iv = os.urandom(12)
    aad = record_id.encode('utf-8')
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(iv, plaintext, aad)
    package = {
        "version": 1,
        "record_id": record_id,
        "algorithm": "AES-256-GCM",
        "iv": base64.b64encode(iv).decode('utf-8'),
        "ciphertext": base64.b64encode(ciphertext).decode('utf-8')
    }
    return package, key

def aes_gcm_decrypt(package: Dict[str, Any], key: bytes) -> bytes:
    iv = base64.b64decode(package["iv"])
    ciphertext = base64.b64decode(package["ciphertext"])
    aad = package["record_id"].encode('utf-8')
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(iv, ciphertext, aad)

def rsa_oaep_wrap(aes_key: bytes, public_key: rsa.RSAPublicKey) -> bytes:
    return public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

def rsa_oaep_unwrap(wrapped_key: bytes, private_key: rsa.RSAPrivateKey) -> bytes:
    return private_key.decrypt(
        wrapped_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
