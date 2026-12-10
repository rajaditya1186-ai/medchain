import base64
import os
from typing import Any, Dict, Optional, Tuple
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def aes_gcm_encrypt(plaintext: bytes, record_id: str, key: Optional[bytes] = None) -> Tuple[Dict[str, Any], bytes]:
    if key is None:
        key = AESGCM.generate_key(bit_length=256)
    iv = os.urandom(12)
    aad = record_id.encode("utf-8")
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(iv, plaintext, aad)
    package = {
        "version": 1,
        "record_id": record_id,
        "algorithm": "AES-256-GCM",
        "iv": base64.b64encode(iv).decode("utf-8"),
        "ciphertext": base64.b64encode(ciphertext).decode("utf-8")
    }
    return package, key

def aes_gcm_decrypt(package: Dict[str, Any], key: bytes) -> bytes:
    iv = base64.b64decode(package["iv"])
    ciphertext = base64.b64decode(package["ciphertext"])
    aad = package["record_id"].encode("utf-8")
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
