import hashlib
import json
import base58
import httpx
from datetime import datetime, timezone
from typing import Dict, Any, Optional, Tuple
from app.config import settings
from app.database import get_database

_memory_ipfs_blobs: Dict[str, bytes] = {}

def decode_cid_multihash(cid: str) -> Dict[str, Any]:
    if not cid or not isinstance(cid, str):
        raise ValueError("Invalid CID: input must be a non-empty string.")

    if not cid.startswith("Qm"):
        raise ValueError(f"Invalid CIDv0 format: CID '{cid}' must start with 'Qm'.")

    try:
        raw_bytes = base58.b58decode(cid)
    except Exception as exc:
        raise ValueError(f"Base58 decoding failed for CID '{cid}': {str(exc)}")

    if len(raw_bytes) != 34:
        raise ValueError(f"Invalid multihash length: expected 34 bytes, got {len(raw_bytes)}.")

    code = raw_bytes[0]
    length = raw_bytes[1]
    digest = raw_bytes[2:]

    if code != 0x12:
        raise ValueError(f"Invalid multihash function code: expected 0x12 (SHA2-256), got {hex(code)}.")

    if length != 0x20:
        raise ValueError(f"Invalid multihash digest length: expected 0x20 (32 bytes), got {hex(length)}.")

    return {
        "multihash_code": code,
        "digest_length": length,
        "digest_hex": digest.hex()
    }

def generate_local_cid(data_bytes: bytes) -> str:
    digest = hashlib.sha256(data_bytes).digest()
    multihash = b"\x12\x20" + digest
    return base58.b58encode(multihash).decode("ascii")

def store_local_blob(cid: str, data_bytes: bytes):
    _memory_ipfs_blobs[cid] = data_bytes
    try:
        db = get_database()
        db.ipfs_blobs.update_one(
            {"_id": cid},
            {"$set": {"_id": cid, "data": data_bytes, "created_at": datetime.now(timezone.utc).isoformat()}},
            upsert=True
        )
    except Exception:
        pass

def fetch_local_blob(cid: str) -> Optional[bytes]:
    if cid in _memory_ipfs_blobs:
        return _memory_ipfs_blobs[cid]
    try:
        db = get_database()
        doc = db.ipfs_blobs.find_one({"_id": cid})
        if doc and "data" in doc:
            data = doc["data"]
            if isinstance(data, str):
                data = data.encode("utf-8")
            _memory_ipfs_blobs[cid] = data
            return data
    except Exception:
        pass
    return None

def pin_package_to_ipfs(package_dict: Dict[str, Any], record_id: str) -> Dict[str, Any]:
    canonical_bytes = json.dumps(
        package_dict,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True
    ).encode("utf-8")

    package_hash = hashlib.sha256(canonical_bytes).hexdigest()

    if settings.PINATA_JWT and settings.PINATA_JWT.strip():
        try:
            headers = {
                "Authorization": f"Bearer {settings.PINATA_JWT.strip()}"
            }
            files = {
                "file": (f"{record_id}.json", canonical_bytes, "application/json")
            }
            data = {
                "pinataMetadata": json.dumps({"name": record_id}),
                "pinataOptions": json.dumps({"cidVersion": 0})
            }
            with httpx.Client(timeout=settings.IPFS_GATEWAY_TIMEOUT_SECONDS) as client:
                res = client.post(
                    "https://api.pinata.cloud/pinning/pinFileToIPFS",
                    headers=headers,
                    files=files,
                    data=data
                )
                if res.status_code == 200:
                    res_json = res.json()
                    pinata_cid = res_json.get("IpfsHash")
                    if pinata_cid:
                        store_local_blob(pinata_cid, canonical_bytes)
                        return {
                            "ipfs_cid": pinata_cid,
                            "package_hash": package_hash,
                            "storage_backend": "pinata"
                        }
        except Exception:
            pass

    local_cid = generate_local_cid(canonical_bytes)
    store_local_blob(local_cid, canonical_bytes)
    return {
        "ipfs_cid": local_cid,
        "package_hash": package_hash,
        "storage_backend": "local"
    }

def fetch_package_by_cid(cid: str) -> bytes:
    local_data = fetch_local_blob(cid)
    if local_data is not None:
        return local_data

    if settings.PINATA_GATEWAY_URL and settings.PINATA_GATEWAY_URL.strip():
        gateway_base = settings.PINATA_GATEWAY_URL.strip().rstrip("/")
        fetch_url = f"{gateway_base}/{cid}"
        try:
            with httpx.Client(timeout=settings.IPFS_GATEWAY_TIMEOUT_SECONDS) as client:
                res = client.get(fetch_url)
                if res.status_code == 200 and res.content:
                    store_local_blob(cid, res.content)
                    return res.content
        except Exception:
            pass

    raise FileNotFoundError(f"Package with CID '{cid}' not found in local store or reachable IPFS gateway.")

def get_storage_stats() -> Dict[str, Any]:
    active_backend = "pinata" if (settings.PINATA_JWT and settings.PINATA_JWT.strip()) else "local"

    gateway_reachable = False
    if active_backend == "pinata" and settings.PINATA_GATEWAY_URL:
        try:
            with httpx.Client(timeout=3.0) as client:
                res = client.get(settings.PINATA_GATEWAY_URL.strip())
                gateway_reachable = res.status_code in (200, 400, 404, 403)
        except Exception:
            gateway_reachable = False
    else:
        gateway_reachable = True

    pin_count = 0
    try:
        db = get_database()
        pin_count = db.records.count_documents({"ipfs_cid": {"$ne": None}})
    except Exception:
        pin_count = len(_memory_ipfs_blobs)

    return {
        "pin_count": pin_count,
        "active_backend": active_backend,
        "storage_backend": active_backend,
        "gateway_reachable": gateway_reachable,
        "gateway_url": settings.PINATA_GATEWAY_URL if settings.PINATA_GATEWAY_URL else None
    }

def get_ipfs_health() -> str:
    if settings.PINATA_JWT and settings.PINATA_JWT.strip():
        return "pinata"
    return "local"
