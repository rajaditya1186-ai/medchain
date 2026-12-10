from typing import Optional, List, Dict, Any, Union
from pydantic import BaseModel, Field

class EncryptedPackageModel(BaseModel):
    version: int = 1
    record_id: str
    algorithm: str = "AES-256-GCM"
    iv: str
    ciphertext: str

class RecordUploadRequest(BaseModel):
    record_id: str
    filename: str
    file_type: str
    file_size: Optional[int] = None
    package: EncryptedPackageModel
    package_hash: Optional[str] = None
    emergency_envelope: Optional[Union[Dict[str, Any], str]] = None

class RecordResponse(BaseModel):
    id: str
    record_id: str
    owner_id: str
    filename: str
    file_type: str
    file_size: int
    ipfs_cid: Optional[str] = "pending"
    storage_backend: Optional[str] = "local"
    package_hash: Optional[str] = None
    blockchain_tx_hash: Optional[str] = None
    uploaded_at: str
    status: str
    package: Optional[Dict[str, Any]] = None
    access_type: Optional[str] = None
    grant_expires_at: Optional[int] = None
    key_envelopes: Optional[List[Dict[str, Any]]] = None
    emergency_grants: Optional[List[Dict[str, Any]]] = None

class RecordPackageResponse(BaseModel):
    record_id: str
    package: Dict[str, Any]
    package_hash: Optional[str] = None
    ipfs_cid: Optional[str] = None
    storage_backend: Optional[str] = None
    envelope: Optional[Union[Dict[str, Any], str]] = None

class StorageStatsResponse(BaseModel):
    pin_count: int
    active_backend: str
    storage_backend: str
    gateway_reachable: bool
    gateway_url: Optional[str] = None

class CryptoParameterReportResponse(BaseModel):
    report_name: str = "Crypto Parameter Report"
    record_id: str
    algorithm: str = "AES-256-GCM"
    key_size_bits: int = 256
    iv_length_bits: int = 96
    tag_length_bits: int = 128
    aad_binding: str = "record_id (UTF-8 bytes of canonical UUID v4)"
    package_version: int = 1
    package_hash: str
    ciphertext_entropy_bits_per_byte: float
    standards: List[str]
    generated_at: str
    disclaimer: str = "Self-check of declared parameters — not a FIPS 140 validation or certification."

class AuditTimelineEvent(BaseModel):
    event_type: str
    tx_hash: Optional[str] = None
    block_number: Optional[int] = None
    timestamp: Optional[int] = None
    iso_timestamp: Optional[str] = None
    record_key: str
    actor_ref: Optional[str] = None
    details: Dict[str, Any] = Field(default_factory=dict)

class RecordAuditResponse(BaseModel):
    record_id: str
    record_key: str
    package_hash: str
    on_chain: bool
    contract_address: Optional[str] = None
    tx_hash: Optional[str] = None
    block_number: Optional[int] = None
    registered_at: Optional[int] = None
    on_chain_hash: Optional[str] = None
    hash_match: bool
    events: List[AuditTimelineEvent] = Field(default_factory=list)
    disclaimer: str = "On-chain ledger stores pseudonymous cryptographic references only. No personal health information (PHI) is committed to the blockchain."