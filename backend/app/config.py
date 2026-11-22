from typing import List
from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    MONGO_URI: str = "mongodb://localhost:27017"
    MONGO_DB_NAME: str = "medchain"
    ALLOW_INMEMORY_DB_FALLBACK: bool = True
    JWT_SECRET_KEY: str = ""
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60
    COOKIE_SECURE: bool = False
    LOGIN_MAX_FAILURES: int = 5
    LOCKOUT_MINUTES: int = 15
    MAX_UPLOAD_REQUEST_BYTES: int = 14680064
    CIPHERTEXT_MIN_ENTROPY: float = 7.0
    GRANT_DEFAULT_HOURS: int = 24
    GRANT_MAX_DAYS: int = 30
    PINATA_JWT: str = ""
    PINATA_GATEWAY_URL: str = "https://gateway.pinata.cloud/ipfs"
    IPFS_GATEWAY_TIMEOUT_SECONDS: float = 10.0
    WEB3_PROVIDER_URI: str = "http://127.0.0.1:8545"
    LEDGER_CONTRACT_ADDRESS: str = ""
    RELAYER_PRIVATE_KEY: str = ""
    BLOCKCHAIN_CHAIN_ID: int = 31337
    BIOGPT_MODEL_ID: str = "microsoft/biogpt"
    AI_ENABLE_NEURAL: bool = False
    CORS_ORIGINS: str = "http://localhost:5173,http://localhost:3000,http://127.0.0.1:5173,http://127.0.0.1:3000"
    EMERGENCY_GRANT_MINUTES: int = 60
    ZKP_PROOF_MAX_AGE_SECONDS: int = 300
    ZKP_VERIFICATION_KEY_PATH: str = "zkp/build/verification_key.json"
    ZKP_MERKLE_TREE_PATH: str = "zkp/build/merkle_tree.json"
    ETA_PUBLIC_KEY_B64: str = ""
    ETA_PUBLIC_KEY_PATH: str = "zkp/build/eta_public_key.b64"

    @property
    def cors_origins_list(self) -> List[str]:
        if not self.CORS_ORIGINS:
            return ["http://localhost:5173", "http://localhost:3000"]
        return [origin.strip() for origin in self.CORS_ORIGINS.split(",") if origin.strip()]

    model_config = SettingsConfigDict(env_file=(".env", "backend/.env", "../backend/.env"), extra="ignore")

settings = Settings()
