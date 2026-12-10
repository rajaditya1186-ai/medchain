import contextvars
import json
import logging
import re
from datetime import datetime, timezone
from app.config import settings

correlation_id_var: contextvars.ContextVar[str] = contextvars.ContextVar("correlation_id", default="-")

SENSITIVE_FIELD_MARKERS = (
    "password",
    "secret",
    "token",
    "private_key",
    "passphrase",
    "jwt",
    "aes_key",
    "raw_key",
    "plaintext",
    "ciphertext",
)

_PEM_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_PDF_STREAM_RE = re.compile(r"%PDF-[\s\S]*")
_BEARER_RE = re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9\-._~+/]+=*")
_KV_SECRET_RE = re.compile(
    r'(?i)(["\']?(?:' + "|".join(SENSITIVE_FIELD_MARKERS) + r')["\']?\s*[:=]\s*)(?:"[^"]*"|\'[^\']*\'|[^\s,}\]]+)'
)

def redact_sensitive_text(value: str) -> str:
    if not isinstance(value, str) or not value:
        return value
    scrubbed = _PEM_KEY_RE.sub("[REDACTED_PRIVATE_KEY]", value)
    scrubbed = _JWT_RE.sub("[REDACTED_JWT]", scrubbed)
    scrubbed = _BEARER_RE.sub(r"\1[REDACTED_TOKEN]", scrubbed)
    scrubbed = _PDF_STREAM_RE.sub("[REDACTED_PLAINTEXT_STREAM]", scrubbed)
    scrubbed = _KV_SECRET_RE.sub(r"\1[REDACTED]", scrubbed)
    return scrubbed

class JsonLogFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "correlation_id": correlation_id_var.get(),
            "message": redact_sensitive_text(record.getMessage()),
        }
        if record.exc_info:
            payload["exception"] = redact_sensitive_text(self.formatException(record.exc_info))
        return json.dumps(payload, default=str)

def configure_logging() -> None:
    root_logger = logging.getLogger()
    level = getattr(logging, (settings.LOG_LEVEL or "INFO").upper(), logging.INFO)
    root_logger.setLevel(level)

    formatter: logging.Formatter
    if (settings.LOG_FORMAT or "json").lower() == "json":
        formatter = JsonLogFormatter()
    else:
        formatter = logging.Formatter("%(asctime)s %(levelname)s [%(name)s] %(message)s")

    if not root_logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(formatter)
        root_logger.addHandler(handler)
    else:
        for handler in root_logger.handlers:
            handler.setFormatter(formatter)

def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(name)
