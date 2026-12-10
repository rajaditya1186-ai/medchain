import secrets
from typing import List, Optional
from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_HARDHAT_PUBLIC_TEST_KEYS = {
    "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
    "59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d",
}

class Settings(BaseSettings):
    ENVIRONMENT: str = "development"
    MONGO_URI: str = "mongodb://localhost:27017"
    MONGO_DB_NAME: str = "medchain"
    ALLOW_INMEMORY_DB_FALLBACK: bool = True
    JWT_SECRET_KEY: str = ""
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60
    COOKIE_SECURE: bool = False
    BCRYPT_WORK_FACTOR: int = 12
    LOGIN_MAX_FAILURES: int = 5
    LOCKOUT_MINUTES: int = 15
    RATE_LIMIT_MAX_TRACKED_KEYS: int = 10000
    AUTH_IP_RATE_LIMIT_WINDOW_SECONDS: int = 60
    AUTH_IP_RATE_LIMIT_MAX_REQUESTS: int = 240
    SENSITIVE_RATE_LIMIT_MAX_REQUESTS: int = 120
    ZKP_RATE_LIMIT_MAX_REQUESTS: int = 60
    ALLOW_LOCAL_IPFS_FALLBACK: Optional[bool] = None
    ALLOW_DEMO_ACCOUNTS: bool = False
    DEMO_PATIENT_EMAIL: str = ""
    DEMO_PATIENT_PASSWORD: str = ""
    DEMO_DOCTOR_EMAIL: str = ""
    DEMO_DOCTOR_PASSWORD: str = ""
    MAX_PLAINTEXT_BYTES: int = 10485760
    MAX_UPLOAD_REQUEST_BYTES: int = 14680064
    CIPHERTEXT_MIN_ENTROPY: float = 7.0
    CIPHERTEXT_SMALL_BYTES_THRESHOLD: int = 1024
    GRANT_DEFAULT_MINUTES: int = 60
    GRANT_MAX_MINUTES: int = 60
    PINATA_JWT: str = ""
    PINATA_API_URL: str = "https://api.pinata.cloud/pinning/pinFileToIPFS"
    PINATA_GATEWAY_URL: str = "https://gateway.pinata.cloud/ipfs"
    IPFS_GATEWAY_TIMEOUT_SECONDS: float = 10.0
    IPFS_STATS_TIMEOUT_SECONDS: float = 3.0
    IPFS_MEMORY_CACHE_MAX_ENTRIES: int = 64
    IPFS_MEMORY_CACHE_MAX_BYTES: int = 67108864
    WEB3_PROVIDER_URI: str = "http://127.0.0.1:8545"
    LEDGER_CONTRACT_ADDRESS: str = ""
    RELAYER_PRIVATE_KEY: str = ""
    BLOCKCHAIN_CHAIN_ID: int = 31337
    WEB3_RPC_TIMEOUT_SECONDS: float = 1.5
    WEB3_RECEIPT_TIMEOUT_SECONDS: float = 6.0
    WEB3_STATUS_CACHE_TTL_SECONDS: float = 3.0
    WEB3_GAS_REGISTER_RECORD: int = 300000
    WEB3_GAS_GRANT_ACCESS: int = 200000
    WEB3_GAS_REVOKE_ACCESS: int = 150000
    WEB3_GAS_EMERGENCY_ACCESS: int = 250000
    BIOGPT_MODEL_ID: str = "microsoft/biogpt"
    AI_ENABLE_NEURAL: bool = False
    CORS_ORIGINS: str = "http://localhost:5173,http://localhost:3000,http://127.0.0.1:5173,http://127.0.0.1:3000"
    EMERGENCY_GRANT_MINUTES: int = 60
    ZKP_PROOF_MAX_AGE_SECONDS: int = 300
    ZKP_VERIFY_TIMEOUT_SECONDS: float = 90.0
    ZKP_VERIFICATION_KEY_PATH: str = "zkp/build/verification_key.json"
    ZKP_MERKLE_TREE_PATH: str = "zkp/build/merkle_tree.json"
    ETA_PUBLIC_KEY_B64: str = ""
    ETA_PUBLIC_KEY_PATH: str = "zkp/build/eta_public_key.b64"
    LOG_LEVEL: str = "INFO"
    LOG_FORMAT: str = "json"

    @model_validator(mode="after")
    def validate_runtime_posture(self) -> "Settings":
        env = (self.ENVIRONMENT or "development").strip().lower()
        if self.ALLOW_LOCAL_IPFS_FALLBACK is None:
            self.ALLOW_LOCAL_IPFS_FALLBACK = (env != "production")
        if env == "production":
            if not self.JWT_SECRET_KEY or len(self.JWT_SECRET_KEY.strip()) < 32:
                raise ValueError("JWT_SECRET_KEY must be at least 32 characters in production.")
            if not self.COOKIE_SECURE:
                raise ValueError("COOKIE_SECURE must be True in production.")
            if self.ALLOW_DEMO_ACCOUNTS:
                raise ValueError("ALLOW_DEMO_ACCOUNTS must be False in production.")
            if self.ALLOW_INMEMORY_DB_FALLBACK:
                raise ValueError("ALLOW_INMEMORY_DB_FALLBACK must be False in production.")
            clean_relayer = (self.RELAYER_PRIVATE_KEY or "").strip().lower().removeprefix("0x")
            if clean_relayer in _HARDHAT_PUBLIC_TEST_KEYS:
                raise ValueError("RELAYER_PRIVATE_KEY cannot use a public Hardhat test key in production.")
            origins = [o.strip() for o in (self.CORS_ORIGINS or "").split(",") if o.strip()]
            if not origins or "*" in origins:
                raise ValueError("CORS_ORIGINS must list explicit origins without wildcards in production.")
        elif not self.JWT_SECRET_KEY or not self.JWT_SECRET_KEY.strip():
            self.JWT_SECRET_KEY = secrets.token_urlsafe(64)
        return self

    @property
    def cors_origins_list(self) -> List[str]:
        if not self.CORS_ORIGINS:
            return []
        return [origin.strip() for origin in self.CORS_ORIGINS.split(",") if origin.strip()]

    model_config = SettingsConfigDict(env_file=(".env", "backend/.env", "../backend/.env"), extra="ignore")

settings = Settings()
