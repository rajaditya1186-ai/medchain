from collections import OrderedDict, deque
import secrets
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Optional, Dict, Any, Tuple
import jwt
from fastapi import Request, HTTPException, status, Depends
import bcrypt
from app.config import settings
from app.database import get_database

DISALLOWED_COMMON_PASSWORDS = {
    "password", "password123", "password123!", "admin", "admin123", "admin123!",
    "welcome123", "welcome123!", "qwerty123", "qwerty123!", "12345678",
    "medchain", "medchain123", "medchain123!", "doctor123", "doctor123!",
    "patient123", "patient123!"
}

_ATTEMPTS_LOCK = threading.Lock()
_IN_MEMORY_LOGIN_ATTEMPTS: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()
_IP_RATE_LOCK = threading.Lock()
_IP_AUTH_WINDOWS: "OrderedDict[str, deque]" = OrderedDict()

def check_ip_rate_limit(request: Request, scope: str = "auth", max_requests_override: Optional[int] = None) -> None:
    max_requests = int(max_requests_override if max_requests_override is not None else settings.AUTH_IP_RATE_LIMIT_MAX_REQUESTS)
    window_sec = int(settings.AUTH_IP_RATE_LIMIT_WINDOW_SECONDS)
    if max_requests <= 0 or window_sec <= 0:
        return
    client_ip = request.client.host if request and request.client else "unknown"
    bucket_key = f"{scope}:{client_ip}"
    now_mono = time.monotonic()
    cutoff = now_mono - window_sec
    with _IP_RATE_LOCK:
        if bucket_key in _IP_AUTH_WINDOWS:
            _IP_AUTH_WINDOWS.move_to_end(bucket_key)
        else:
            max_keys = max(100, int(settings.RATE_LIMIT_MAX_TRACKED_KEYS))
            while len(_IP_AUTH_WINDOWS) >= max_keys:
                _IP_AUTH_WINDOWS.popitem(last=False)
            _IP_AUTH_WINDOWS[bucket_key] = deque()
        q = _IP_AUTH_WINDOWS[bucket_key]
        while q and q[0] < cutoff:
            q.popleft()
        if len(q) >= max_requests:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many authentication requests from this IP address. Please try again later."
            )
        q.append(now_mono)

def clear_ip_rate_limits() -> None:
    with _IP_RATE_LOCK:
        _IP_AUTH_WINDOWS.clear()

def hash_password(password: str) -> str:
    salt = bcrypt.gensalt(rounds=settings.BCRYPT_WORK_FACTOR)
    return bcrypt.hashpw(password.encode("utf-8"), salt).decode("utf-8")

def verify_password(plain_password: str, hashed_password: str) -> bool:
    try:
        return bcrypt.checkpw(plain_password.encode("utf-8"), hashed_password.encode("utf-8"))
    except Exception:
        return False

def validate_password_strength(password: str, email: str = "") -> Tuple[bool, Optional[str]]:
    if not password or len(password) < 8 or len(password) > 128:
        return False, "Password must be between 8 and 128 characters in length."
    if len(password.encode("utf-8")) > 72:
        return False, "Password must not exceed 72 bytes when UTF-8 encoded (bcrypt limit)."
    if not any(c.isupper() for c in password):
        return False, "Password must contain at least one uppercase letter (A-Z)."
    if not any(c.islower() for c in password):
        return False, "Password must contain at least one lowercase letter (a-z)."
    if not any(c.isdigit() for c in password):
        return False, "Password must contain at least one numerical digit (0-9)."
    if not any(not c.isalnum() for c in password):
        return False, "Password must contain at least one special symbol or punctuation character."
    if password.lower() in DISALLOWED_COMMON_PASSWORDS:
        return False, "Password is on the blocklist of common or compromised passwords."
    if email and "@" in email:
        local_part = email.split("@")[0].strip().lower()
        if len(local_part) >= 3 and local_part in password.lower():
            return False, "Password cannot contain parts of your email address."
    return True, None

def check_account_lockout(email: str, db=None) -> Tuple[bool, int]:
    clean_email = email.lower().strip()
    now = datetime.now(timezone.utc)
    if db is not None:
        user = db.users.find_one({"email": clean_email})
        if user and user.get("locked_until"):
            try:
                locked_until_dt = datetime.fromisoformat(user["locked_until"])
                if now < locked_until_dt:
                    remaining = int((locked_until_dt - now).total_seconds())
                    return True, max(1, remaining)
                else:
                    db.users.update_one(
                        {"_id": user["_id"]},
                        {"$set": {"failed_login_count": 0, "locked_until": None}}
                    )
            except Exception:
                pass
    with _ATTEMPTS_LOCK:
        record = _IN_MEMORY_LOGIN_ATTEMPTS.get(clean_email)
        if record and record.get("locked_until"):
            if now < record["locked_until"]:
                remaining = int((record["locked_until"] - now).total_seconds())
                return True, max(1, remaining)
            record["failed_count"] = 0
            record["locked_until"] = None
    return False, 0

def record_failed_login(email: str, db=None, request: Optional[Request] = None) -> int:
    clean_email = email.lower().strip()
    now = datetime.now(timezone.utc)
    failed_count = 1
    if db is not None:
        user = db.users.find_one({"email": clean_email})
        if user:
            current_count = int(user.get("failed_login_count", 0)) + 1
            failed_count = current_count
            updates: Dict[str, Any] = {"failed_login_count": current_count}
            if current_count >= settings.LOGIN_MAX_FAILURES:
                lock_dt = now + timedelta(minutes=settings.LOCKOUT_MINUTES)
                updates["locked_until"] = lock_dt.isoformat()
                log_security_event("account_lockout", clean_email, "locked", request, f"Locked for {settings.LOCKOUT_MINUTES}m")
            db.users.update_one({"_id": user["_id"]}, {"$set": updates})

    with _ATTEMPTS_LOCK:
        if clean_email in _IN_MEMORY_LOGIN_ATTEMPTS:
            _IN_MEMORY_LOGIN_ATTEMPTS.move_to_end(clean_email)
        else:
            max_keys = max(100, int(settings.RATE_LIMIT_MAX_TRACKED_KEYS))
            while len(_IN_MEMORY_LOGIN_ATTEMPTS) >= max_keys:
                _IN_MEMORY_LOGIN_ATTEMPTS.popitem(last=False)
            _IN_MEMORY_LOGIN_ATTEMPTS[clean_email] = {
                "failed_count": 0,
                "last_failed": now,
                "locked_until": None
            }
        entry = _IN_MEMORY_LOGIN_ATTEMPTS[clean_email]
        entry["failed_count"] += 1
        entry["last_failed"] = now
        if entry["failed_count"] >= settings.LOGIN_MAX_FAILURES:
            entry["locked_until"] = now + timedelta(minutes=settings.LOCKOUT_MINUTES)
            log_security_event("account_lockout", clean_email, "locked", request, f"Locked for {settings.LOCKOUT_MINUTES}m")
        mem_count = entry["failed_count"]
    return max(failed_count, mem_count)

def reset_failed_logins(email: str, db=None):
    clean_email = email.lower().strip()
    if db is not None:
        db.users.update_one(
            {"email": clean_email},
            {"$set": {"failed_login_count": 0, "locked_until": None}}
        )
    with _ATTEMPTS_LOCK:
        if clean_email in _IN_MEMORY_LOGIN_ATTEMPTS:
            _IN_MEMORY_LOGIN_ATTEMPTS[clean_email]["failed_count"] = 0
            _IN_MEMORY_LOGIN_ATTEMPTS[clean_email]["locked_until"] = None

def log_security_event(event_type: str, user_email: str, status: str, request: Optional[Request] = None, detail: str = ""):
    try:
        db = get_database()
        if db is not None:
            ip = request.client.host if request and request.client else "unknown"
            ua = request.headers.get("user-agent", "unknown") if request else "unknown"
            doc = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "event_type": event_type,
                "user_email": user_email.lower() if user_email else "anonymous",
                "status": status,
                "ip_address": ip,
                "user_agent": ua,
                "detail": detail
            }
            db.security_audit_logs.insert_one(doc)
    except Exception:
        pass

def generate_csrf_token() -> str:
    return secrets.token_urlsafe(32)

def extract_token_from_request(request: Request) -> Optional[str]:
    return request.cookies.get("access_token")

def create_access_token(data: dict, csrf_token: str, expires_delta: Optional[timedelta] = None) -> str:
    to_encode = data.copy()
    now = datetime.now(timezone.utc)
    if expires_delta:
        expire = now + expires_delta
    else:
        expire = now + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({
        "iat": int(now.timestamp()),
        "exp": int(expire.timestamp()),
        "csrf_token": csrf_token
    })
    return jwt.encode(to_encode, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)

def get_current_user(request: Request) -> Dict[str, Any]:
    token = extract_token_from_request(request)
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated. Missing access token."
        )

    try:
        payload = jwt.decode(token, settings.JWT_SECRET_KEY, algorithms=[settings.JWT_ALGORITHM])
        sub = payload.get("sub")
        if not sub:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid token claims. Missing subject."
            )

        db = get_database()
        user = db.users.find_one({"_id": sub})
        if not user:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="User not found."
            )

        token_tv = payload.get("tv")
        user_tv = int(user.get("token_version", 0))
        if token_tv is not None and int(token_tv) != user_tv:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Session invalidated after credential update. Please log in again."
            )

        pwd_changed = user.get("password_changed_at")
        token_iat = payload.get("iat")
        if pwd_changed and token_iat is not None and token_tv is None:
            try:
                pwd_ts = int(datetime.fromisoformat(str(pwd_changed)).timestamp())
                if int(token_iat) < pwd_ts:
                    raise HTTPException(
                        status_code=status.HTTP_401_UNAUTHORIZED,
                        detail="Session invalidated after password change. Please log in again."
                    )
            except ValueError:
                pass

        user["id"] = str(user["_id"])
        return user
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session expired. Please log in again."
        )
    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication token."
        )

def verify_csrf(request: Request):
    if request.method in ["GET", "OPTIONS", "HEAD"]:
        return

    path = request.url.path
    if path in ["/auth/login", "/auth/register"]:
        return

    token = extract_token_from_request(request)
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated. Missing session token."
        )

    try:
        payload = jwt.decode(token, settings.JWT_SECRET_KEY, algorithms=[settings.JWT_ALGORITHM])
        expected_csrf = payload.get("csrf_token")
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session expired. Please log in again."
        )
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication session token."
        )

    if not expected_csrf:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CSRF verification failed: Token claims missing CSRF binding."
        )

    actual_csrf = request.headers.get("X-CSRF-Token") or request.headers.get("x-csrf-token")
    if not actual_csrf:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CSRF verification failed: Missing X-CSRF-Token header."
        )

    cookie_csrf = request.cookies.get("csrf_token")
    if not cookie_csrf:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CSRF verification failed: Missing csrf_token cookie."
        )

    if not secrets.compare_digest(actual_csrf, cookie_csrf) or not secrets.compare_digest(actual_csrf, expected_csrf):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CSRF verification failed: Token mismatch."
        )

class RoleChecker:
    def __init__(self, allowed_roles: list[str]):
        self.allowed_roles = allowed_roles

    def __call__(self, current_user: Dict[str, Any] = Depends(get_current_user)):
        if current_user.get("role") not in self.allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Access forbidden: User role must be one of {self.allowed_roles}."
            )
        return current_user
