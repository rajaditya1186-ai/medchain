import json
import os
import hashlib
import threading
import time
from typing import Dict, List, Optional, Any
from web3 import Web3
from hexbytes import HexBytes

from app.config import settings
from app.utils.logging_utils import get_logger

logger = get_logger(__name__)

MEDCHAIN_LEDGER_ABI = [
    {
        "inputs": [],
        "stateMutability": "nonpayable",
        "type": "constructor"
    },
    {
        "anonymous": False,
        "inputs": [
            {"indexed": True, "internalType": "bytes32", "name": "recordKey", "type": "bytes32"},
            {"indexed": True, "internalType": "bytes32", "name": "doctorRef", "type": "bytes32"},
            {"indexed": False, "internalType": "uint256", "name": "expiresAt", "type": "uint256"},
            {"indexed": False, "internalType": "uint256", "name": "timestamp", "type": "uint256"}
        ],
        "name": "AccessGranted",
        "type": "event"
    },
    {
        "anonymous": False,
        "inputs": [
            {"indexed": True, "internalType": "bytes32", "name": "recordKey", "type": "bytes32"},
            {"indexed": True, "internalType": "bytes32", "name": "doctorRef", "type": "bytes32"},
            {"indexed": False, "internalType": "uint256", "name": "timestamp", "type": "uint256"}
        ],
        "name": "AccessRevoked",
        "type": "event"
    },
    {
        "anonymous": False,
        "inputs": [
            {"indexed": True, "internalType": "bytes32", "name": "recordKey", "type": "bytes32"},
            {"indexed": True, "internalType": "bytes32", "name": "doctorRef", "type": "bytes32"},
            {"indexed": False, "internalType": "bytes32", "name": "nullifierHash", "type": "bytes32"},
            {"indexed": False, "internalType": "uint256", "name": "expiresAt", "type": "uint256"},
            {"indexed": False, "internalType": "uint256", "name": "timestamp", "type": "uint256"}
        ],
        "name": "EmergencyAccess",
        "type": "event"
    },
    {
        "anonymous": False,
        "inputs": [
            {"indexed": True, "internalType": "bytes32", "name": "recordKey", "type": "bytes32"},
            {"indexed": False, "internalType": "bytes32", "name": "packageHash", "type": "bytes32"},
            {"indexed": True, "internalType": "bytes32", "name": "ownerRef", "type": "bytes32"},
            {"indexed": False, "internalType": "uint256", "name": "timestamp", "type": "uint256"}
        ],
        "name": "RecordRegistered",
        "type": "event"
    },
    {
        "inputs": [{"internalType": "bytes32", "name": "recordKey", "type": "bytes32"}],
        "name": "getRecord",
        "outputs": [
            {"internalType": "bytes32", "name": "packageHash", "type": "bytes32"},
            {"internalType": "bytes32", "name": "ownerRef", "type": "bytes32"},
            {"internalType": "uint256", "name": "registeredAt", "type": "uint256"},
            {"internalType": "bool", "name": "exists", "type": "bool"}
        ],
        "stateMutability": "view",
        "type": "function"
    },
    {
        "inputs": [
            {"internalType": "bytes32", "name": "recordKey", "type": "bytes32"},
            {"internalType": "bytes32", "name": "doctorRef", "type": "bytes32"},
            {"internalType": "bytes32", "name": "nullifierHash", "type": "bytes32"},
            {"internalType": "uint256", "name": "expiresAt", "type": "uint256"}
        ],
        "name": "logEmergency",
        "outputs": [],
        "stateMutability": "nonpayable",
        "type": "function"
    },
    {
        "inputs": [
            {"internalType": "bytes32", "name": "recordKey", "type": "bytes32"},
            {"internalType": "bytes32", "name": "doctorRef", "type": "bytes32"},
            {"internalType": "uint256", "name": "expiresAt", "type": "uint256"}
        ],
        "name": "logGrant",
        "outputs": [],
        "stateMutability": "nonpayable",
        "type": "function"
    },
    {
        "inputs": [
            {"internalType": "bytes32", "name": "recordKey", "type": "bytes32"},
            {"internalType": "bytes32", "name": "doctorRef", "type": "bytes32"}
        ],
        "name": "logRevocation",
        "outputs": [],
        "stateMutability": "nonpayable",
        "type": "function"
    },
    {
        "inputs": [
            {"internalType": "bytes32", "name": "recordKey", "type": "bytes32"},
            {"internalType": "bytes32", "name": "packageHash", "type": "bytes32"},
            {"internalType": "bytes32", "name": "ownerRef", "type": "bytes32"}
        ],
        "name": "registerRecord",
        "outputs": [],
        "stateMutability": "nonpayable",
        "type": "function"
    },
    {
        "inputs": [],
        "name": "relayer",
        "outputs": [{"internalType": "address", "name": "", "type": "address"}],
        "stateMutability": "view",
        "type": "function"
    },
    {
        "inputs": [
            {"internalType": "bytes32", "name": "recordKey", "type": "bytes32"},
            {"internalType": "bytes32", "name": "doctorRef", "type": "bytes32"}
        ],
        "name": "isAccessActive",
        "outputs": [{"internalType": "bool", "name": "", "type": "bool"}],
        "stateMutability": "view",
        "type": "function"
    },
    {
        "inputs": [
            {"internalType": "bytes32", "name": "", "type": "bytes32"},
            {"internalType": "bytes32", "name": "", "type": "bytes32"}
        ],
        "name": "emergencyExpiries",
        "outputs": [{"internalType": "uint256", "name": "", "type": "uint256"}],
        "stateMutability": "view",
        "type": "function"
    }
]

def hash_to_bytes32(text: str) -> bytes:
    clean = text.strip()
    if clean.startswith("0x"):
        clean = clean[2:]
    if clean.startswith("sha256:"):
        clean = clean[7:]
    if len(clean) == 64 and all(c in "0123456789abcdefABCDEF" for c in clean):
        return bytes.fromhex(clean)
    return hashlib.sha256(text.encode("utf-8")).digest()

class BlockchainService:
    def __init__(self):
        self.w3: Optional[Web3] = None
        self.contract = None
        self.contract_address: Optional[str] = None
        self.account = None
        self._last_connected_check: float = 0.0
        self._connected_cache: Optional[bool] = None
        self._tx_lock = threading.Lock()
        self.init_web3()

    def init_web3(self):
        try:
            provider_url = (settings.WEB3_PROVIDER_URI or "").strip()
            if not provider_url:
                self.w3 = None
                self.contract = None
                self.contract_address = None
                return
            self.w3 = Web3(Web3.HTTPProvider(provider_url, request_kwargs={"timeout": settings.WEB3_RPC_TIMEOUT_SECONDS}))

            if settings.RELAYER_PRIVATE_KEY:
                try:
                    self.account = self.w3.eth.account.from_key(settings.RELAYER_PRIVATE_KEY)
                except Exception as exc:
                    logger.warning("Invalid relayer private key configuration: %s", exc)
                    self.account = None

            address = settings.LEDGER_CONTRACT_ADDRESS
            abi = MEDCHAIN_LEDGER_ABI

            app_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            repo_root = os.path.dirname(os.path.dirname(app_dir))
            possible_metadata_paths = [
                os.path.join(app_dir, "blockchain", "contract_metadata.json"),
                os.path.join(repo_root, "blockchain", "deployments", "localhost.json"),
                os.path.join(repo_root, "blockchain", "artifacts", "contracts", "MedChainLedger.sol", "MedChainLedger.json")
            ]

            for path in possible_metadata_paths:
                if os.path.exists(path):
                    try:
                        with open(path, "r", encoding="utf-8") as f:
                            data = json.load(f)
                            if not address:
                                address = data.get("contractAddress")
                            if "abi" in data:
                                abi = data["abi"]
                    except Exception as exc:
                        logger.warning("Failed reading contract metadata from %s: %s", path, exc)
                if address:
                    break

            if address:
                self.contract_address = Web3.to_checksum_address(address)
                self.contract = self.w3.eth.contract(address=self.contract_address, abi=abi)
            else:
                self.contract = None
                self.contract_address = None
        except Exception as exc:
            logger.warning("Web3 initialization failed cleanly: %s", exc)
            self.w3 = None
            self.contract = None
            self.account = None

    def is_connected(self) -> bool:
        if not self.w3:
            return False
        now = time.time()
        if self._connected_cache is not None and (now - self._last_connected_check) < settings.WEB3_STATUS_CACHE_TTL_SECONDS:
            return self._connected_cache
        try:
            connected = bool(self.w3.is_connected())
        except Exception:
            connected = False
        self._connected_cache = connected
        self._last_connected_check = now
        return connected

    def get_ledger_health(self) -> str:
        if not self.is_connected():
            return "down"
        if not self.contract or not self.account:
            return "not_configured"
        return "operational"

    def _send_relayer_tx(self, contract_fn, gas_limit: int) -> Optional[Dict[str, Any]]:
        if not self.is_connected() or not self.contract or not self.account or not settings.RELAYER_PRIVATE_KEY:
            return None
        try:
            with self._tx_lock:
                nonce = self.w3.eth.get_transaction_count(self.account.address, "pending")
                gas_price = self.w3.eth.gas_price
                tx = contract_fn.build_transaction({
                    "from": self.account.address,
                    "nonce": nonce,
                    "gas": gas_limit,
                    "gasPrice": gas_price,
                    "chainId": settings.BLOCKCHAIN_CHAIN_ID
                })
                signed_tx = self.w3.eth.account.sign_transaction(tx, private_key=settings.RELAYER_PRIVATE_KEY)
                tx_hash = self.w3.eth.send_raw_transaction(signed_tx.raw_transaction)

            receipt = self.w3.eth.wait_for_transaction_receipt(
                tx_hash,
                timeout=settings.WEB3_RECEIPT_TIMEOUT_SECONDS
            )
            if receipt.status != 1:
                logger.warning("On-chain transaction reverted (status=%s)", receipt.status)
                return None

            tx_hash_hex = tx_hash.hex()
            if not tx_hash_hex.startswith("0x"):
                tx_hash_hex = "0x" + tx_hash_hex

            return {
                "tx_hash": tx_hash_hex,
                "block_number": receipt.blockNumber,
                "gas_used": receipt.gasUsed
            }
        except Exception as exc:
            logger.warning("On-chain transaction submission failed: %s", exc)
            return None

    def register_record(
        self,
        record_id: str,
        package_hash: str,
        owner_id: str
    ) -> Optional[Dict[str, Any]]:
        record_key = hash_to_bytes32(record_id)
        pkg_hash_bytes = hash_to_bytes32(package_hash)
        owner_ref = hash_to_bytes32(owner_id)
        receipt = self._send_relayer_tx(
            self.contract.functions.registerRecord(record_key, pkg_hash_bytes, owner_ref) if self.contract else None,
            settings.WEB3_GAS_REGISTER_RECORD
        ) if self.contract else None
        if not receipt:
            return None
        return {
            "status": "confirmed",
            "tx_hash": receipt["tx_hash"],
            "block_number": receipt["block_number"],
            "record_key": "0x" + record_key.hex(),
            "package_hash": "0x" + pkg_hash_bytes.hex(),
            "owner_ref": "0x" + owner_ref.hex(),
            "contract_address": self.contract_address,
            "gas_used": receipt["gas_used"]
        }

    def log_grant(
        self,
        record_id: str,
        doctor_id: str,
        expires_at: int
    ) -> Optional[Dict[str, Any]]:
        if not self.contract:
            return None
        record_key = hash_to_bytes32(record_id)
        doctor_ref = hash_to_bytes32(doctor_id)
        receipt = self._send_relayer_tx(
            self.contract.functions.logGrant(record_key, doctor_ref, int(expires_at)),
            settings.WEB3_GAS_GRANT_ACCESS
        )
        if not receipt:
            return None
        return {
            "status": "confirmed",
            "tx_hash": receipt["tx_hash"],
            "block_number": receipt["block_number"],
            "record_key": "0x" + record_key.hex(),
            "doctor_ref": "0x" + doctor_ref.hex(),
            "expires_at": int(expires_at)
        }

    def log_revocation(
        self,
        record_id: str,
        doctor_id: str
    ) -> Optional[Dict[str, Any]]:
        if not self.contract:
            return None
        record_key = hash_to_bytes32(record_id)
        doctor_ref = hash_to_bytes32(doctor_id)
        receipt = self._send_relayer_tx(
            self.contract.functions.logRevocation(record_key, doctor_ref),
            settings.WEB3_GAS_REVOKE_ACCESS
        )
        if not receipt:
            return None
        return {
            "status": "confirmed",
            "tx_hash": receipt["tx_hash"],
            "block_number": receipt["block_number"],
            "record_key": "0x" + record_key.hex(),
            "doctor_ref": "0x" + doctor_ref.hex()
        }

    def log_emergency(
        self,
        record_id: str,
        doctor_id: str,
        nullifier_str: str,
        expires_at: int
    ) -> Optional[Dict[str, Any]]:
        if not self.contract:
            return None
        record_key = hash_to_bytes32(record_id)
        doctor_ref = hash_to_bytes32(doctor_id)
        nullifier_hash = hash_to_bytes32(nullifier_str)
        receipt = self._send_relayer_tx(
            self.contract.functions.logEmergency(record_key, doctor_ref, nullifier_hash, int(expires_at)),
            settings.WEB3_GAS_EMERGENCY_ACCESS
        )
        if not receipt:
            return None
        return {
            "status": "confirmed",
            "tx_hash": receipt["tx_hash"],
            "block_number": receipt["block_number"],
            "record_key": "0x" + record_key.hex(),
            "doctor_ref": "0x" + doctor_ref.hex(),
            "nullifier_hash": "0x" + nullifier_hash.hex(),
            "expires_at": int(expires_at)
        }

    def get_record(self, record_id: str) -> Optional[Dict[str, Any]]:
        if not self.is_connected() or not self.contract:
            return None

        try:
            record_key = hash_to_bytes32(record_id)
            result = self.contract.functions.getRecord(record_key).call()
            package_hash_raw = HexBytes(result[0]).hex()
            owner_ref_raw = HexBytes(result[1]).hex()
            registered_at = int(result[2])
            exists = bool(result[3])

            return {
                "record_key": "0x" + record_key.hex(),
                "package_hash": package_hash_raw,
                "owner_ref": owner_ref_raw,
                "registered_at": registered_at,
                "exists": exists
            }
        except Exception:
            return None

    def is_access_active(self, record_id: str, doctor_id: str) -> Optional[bool]:
        if not self.is_connected() or not self.contract:
            return None

        try:
            record_key = hash_to_bytes32(record_id)
            doctor_ref = hash_to_bytes32(doctor_id)
            return bool(self.contract.functions.isAccessActive(record_key, doctor_ref).call())
        except Exception:
            return None

    def get_audit_timeline(self, record_id: str, record_doc: Dict[str, Any]) -> Dict[str, Any]:
        record_key = hash_to_bytes32(record_id)
        record_key_hex = "0x" + record_key.hex()
        expected_hash = (record_doc.get("package_hash") or "").strip().lower().replace("sha256:", "").replace("0x", "")

        on_chain_record = self.get_record(record_id)
        on_chain_exists = bool(on_chain_record and on_chain_record["exists"])

        on_chain_hash_normalized = ""
        registered_at = None
        owner_ref_hex = None

        if on_chain_record and on_chain_exists:
            on_chain_hash_normalized = on_chain_record["package_hash"].lower().replace("0x", "")
            registered_at = on_chain_record["registered_at"]
            owner_ref_hex = on_chain_record["owner_ref"]

        hash_match = False
        if on_chain_exists and expected_hash:
            hash_match = (on_chain_hash_normalized == expected_hash)

        events: List[Dict[str, Any]] = []

        if on_chain_exists:
            reg_tx_hash = record_doc.get("blockchain_tx_hash")
            reg_block_number = None
            try:
                if self.is_connected() and self.contract:
                    reg_filter = self.contract.events.RecordRegistered.create_filter(
                        from_block=0,
                        argument_filters={"recordKey": record_key}
                    )
                    reg_entries = reg_filter.get_all_entries()
                    if reg_entries:
                        raw_tx_hex = HexBytes(reg_entries[0].transactionHash).hex()
                        reg_tx_hash = raw_tx_hex if raw_tx_hex.startswith("0x") else f"0x{raw_tx_hex}"
                        reg_block_number = reg_entries[0].blockNumber
            except Exception:
                pass
            reg_event = {
                "event_type": "RecordRegistered",
                "tx_hash": reg_tx_hash,
                "block_number": reg_block_number,
                "timestamp": registered_at,
                "iso_timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(registered_at)) if registered_at else None,
                "record_key": record_key_hex,
                "actor_ref": owner_ref_hex,
                "details": {
                    "package_hash": "0x" + on_chain_hash_normalized,
                    "action": "IMMUTABLE_ON_CHAIN_ANCHOR"
                }
            }
            events.append(reg_event)

            try:
                if self.is_connected() and self.contract:
                    grant_filter = self.contract.events.AccessGranted.create_filter(
                        from_block=0,
                        argument_filters={"recordKey": record_key}
                    )
                    for log in grant_filter.get_all_entries():
                        events.append({
                            "event_type": "AccessGranted",
                            "tx_hash": HexBytes(log.transactionHash).hex(),
                            "block_number": log.blockNumber,
                            "timestamp": log.args.timestamp,
                            "iso_timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(log.args.timestamp)),
                            "record_key": record_key_hex,
                            "actor_ref": HexBytes(log.args.doctorRef).hex(),
                            "details": {
                                "expires_at": log.args.expiresAt,
                                "iso_expires_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(log.args.expiresAt))
                            }
                        })

                    rev_filter = self.contract.events.AccessRevoked.create_filter(
                        from_block=0,
                        argument_filters={"recordKey": record_key}
                    )
                    for log in rev_filter.get_all_entries():
                        events.append({
                            "event_type": "AccessRevoked",
                            "tx_hash": HexBytes(log.transactionHash).hex(),
                            "block_number": log.blockNumber,
                            "timestamp": log.args.timestamp,
                            "iso_timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(log.args.timestamp)),
                            "record_key": record_key_hex,
                            "actor_ref": HexBytes(log.args.doctorRef).hex(),
                            "details": {
                                "action": "REVOCATION_ANCHORED"
                            }
                        })

                    emerg_filter = self.contract.events.EmergencyAccess.create_filter(
                        from_block=0,
                        argument_filters={"recordKey": record_key}
                    )
                    for log in emerg_filter.get_all_entries():
                        events.append({
                            "event_type": "EmergencyAccess",
                            "tx_hash": HexBytes(log.transactionHash).hex(),
                            "block_number": log.blockNumber,
                            "timestamp": log.args.timestamp,
                            "iso_timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(log.args.timestamp)),
                            "record_key": record_key_hex,
                            "actor_ref": HexBytes(log.args.doctorRef).hex(),
                            "details": {
                                "nullifier_hash": HexBytes(log.args.nullifierHash).hex(),
                                "expires_at": log.args.expiresAt,
                                "iso_expires_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(log.args.expiresAt))
                            }
                        })
            except Exception:
                pass

        events.sort(key=lambda x: (x.get("timestamp") or 0))

        return {
            "record_id": record_id,
            "record_key": record_key_hex,
            "package_hash": record_doc.get("package_hash") or "",
            "on_chain": on_chain_exists,
            "contract_address": self.contract_address,
            "tx_hash": record_doc.get("blockchain_tx_hash"),
            "block_number": events[0].get("block_number") if events else None,
            "registered_at": registered_at,
            "on_chain_hash": ("0x" + on_chain_hash_normalized) if on_chain_hash_normalized else None,
            "hash_match": hash_match,
            "events": events,
            "disclaimer": "On-chain ledger stores pseudonymous cryptographic references only. No personal health information (PHI) is committed to the blockchain."
        }

blockchain_service = BlockchainService()