import secrets
import uuid
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, status, Response, Request
from pymongo.errors import DuplicateKeyError
from app.config import settings
from app.database import get_database
from app.models.user import (
    UserRegister,
    UserLogin,
    UserResponse,
    SecurityPostureResponse
)
from app.routes.users import build_user_response
from app.utils.security import (
    hash_password,
    verify_password,
    generate_csrf_token,
    create_access_token,
    get_current_user,
    verify_csrf,
    validate_password_strength,
    log_security_event,
    check_account_lockout,
    record_failed_login,
    reset_failed_logins,
    check_ip_rate_limit,
    RoleChecker
)

router = APIRouter(tags=["auth"])
_DUMMY_BCRYPT_HASH = hash_password(secrets.token_urlsafe(24))

@router.post("/auth/register", status_code=status.HTTP_201_CREATED)
def register(user_data: UserRegister, response: Response, request: Request):
    check_ip_rate_limit(request, "register")
    valid_pwd, pwd_error = validate_password_strength(user_data.password, user_data.email)
    if not valid_pwd:
        log_security_event("register_failure", user_data.email, "failed", request, pwd_error or "")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=pwd_error or "Password does not meet complexity requirements."
        )

    db = get_database()
    email_clean = user_data.email.lower().strip()
    existing_user = db.users.find_one({"email": email_clean})
    if existing_user:
        log_security_event("register_failure", email_clean, "failed", request, "Email already exists")
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A user with this email address already exists."
        )

    user_id = str(uuid.uuid4())
    now_iso = datetime.now(timezone.utc).isoformat()
    new_user = {
        "_id": user_id,
        "name": user_data.name.strip(),
        "email": email_clean,
        "password_hash": hash_password(user_data.password),
        "role": user_data.role,
        "specialization": user_data.specialization,
        "license_number": user_data.license_number,
        "hospital_affiliation": user_data.hospital_affiliation or user_data.hospital_name,
        "date_of_birth": user_data.date_of_birth or user_data.dob,
        "blood_group": user_data.blood_group,
        "phone": user_data.phone,
        "gender": user_data.gender,
        "public_key": None,
        "public_key_fingerprint": None,
        "public_key_registered_at": None,
        "failed_login_count": 0,
        "locked_until": None,
        "token_version": 0,
        "created_at": now_iso
    }
    try:
        db.users.insert_one(new_user)
    except DuplicateKeyError:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A user with this email address already exists."
        )

    log_security_event("register_success", email_clean, "success", request, f"Role: {user_data.role}")

    csrf_token = generate_csrf_token()
    token_data = {
        "sub": user_id,
        "role": new_user["role"],
        "email": new_user["email"],
        "name": new_user["name"],
        "tv": 0
    }
    access_token = create_access_token(data=token_data, csrf_token=csrf_token)

    response.set_cookie(
        key="access_token",
        value=access_token,
        httponly=True,
        secure=settings.COOKIE_SECURE,
        samesite="strict",
        path="/"
    )
    response.set_cookie(
        key="csrf_token",
        value=csrf_token,
        httponly=False,
        secure=settings.COOKIE_SECURE,
        samesite="strict",
        path="/"
    )

    return {
        "status": "success",
        "detail": "User registered successfully.",
        "id": user_id,
        "user_id": user_id,
        "name": new_user["name"],
        "email": new_user["email"],
        "role": new_user["role"],
        "csrf_token": csrf_token
    }

@router.post("/auth/login")
def login(login_data: UserLogin, response: Response, request: Request):
    check_ip_rate_limit(request, "login")
    db = get_database()
    email_clean = login_data.email.lower().strip()

    is_locked, remaining_sec = check_account_lockout(email_clean, db)
    if is_locked:
        remaining_min = max(1, (remaining_sec + 59) // 60)
        log_security_event("login_blocked_lockout", email_clean, "blocked", request, f"Locked: {remaining_min}m remaining")
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Account temporarily locked due to consecutive failed login attempts. Please try again in {remaining_min} minutes."
        )

    user = db.users.find_one({"email": email_clean})

    if not user:
        verify_password(login_data.password, _DUMMY_BCRYPT_HASH)
        count = record_failed_login(email_clean, db, request)
        log_security_event("login_failure", email_clean, "failed", request, "Unknown email")
        if count >= settings.LOGIN_MAX_FAILURES:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=f"Account temporarily locked due to {settings.LOGIN_MAX_FAILURES} consecutive failed login attempts."
            )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password."
        )

    pwd_hash = user.get("password_hash") or ""
    if not verify_password(login_data.password, pwd_hash):
        count = record_failed_login(email_clean, db, request)
        log_security_event("login_failure", email_clean, "failed", request, "Wrong password")
        if count >= settings.LOGIN_MAX_FAILURES:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=f"Account temporarily locked due to {settings.LOGIN_MAX_FAILURES} consecutive failed login attempts."
            )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password."
        )

    reset_failed_logins(email_clean, db)
    log_security_event("login_success", email_clean, "success", request, f"Role: {user['role']}")

    csrf_token = generate_csrf_token()
    token_data = {
        "sub": str(user["_id"]),
        "role": user["role"],
        "email": user["email"],
        "name": user["name"],
        "tv": int(user.get("token_version", 0))
    }
    access_token = create_access_token(data=token_data, csrf_token=csrf_token)

    response.set_cookie(
        key="access_token",
        value=access_token,
        httponly=True,
        secure=settings.COOKIE_SECURE,
        samesite="strict",
        path="/"
    )
    response.set_cookie(
        key="csrf_token",
        value=csrf_token,
        httponly=False,
        secure=settings.COOKIE_SECURE,
        samesite="strict",
        path="/"
    )

    return {
        "id": str(user["_id"]),
        "name": user["name"],
        "email": user["email"],
        "role": user["role"],
        "specialization": user.get("specialization"),
        "license_number": user.get("license_number"),
        "hospital_affiliation": user.get("hospital_affiliation"),
        "date_of_birth": user.get("date_of_birth"),
        "blood_group": user.get("blood_group"),
        "public_key": user.get("public_key"),
        "public_key_fingerprint": user.get("public_key_fingerprint"),
        "csrf_token": csrf_token
    }

@router.post("/auth/logout", dependencies=[Depends(verify_csrf)])
def logout(response: Response, request: Request, current_user: dict = Depends(get_current_user)):
    db = get_database()
    db.users.update_one({"_id": current_user["_id"]}, {"$inc": {"token_version": 1}})
    log_security_event("logout", "session_ended", "success", request, "User logged out and token version rotated")
    response.set_cookie(
        key="access_token",
        value="",
        httponly=True,
        secure=settings.COOKIE_SECURE,
        samesite="strict",
        path="/",
        max_age=0
    )
    response.set_cookie(
        key="csrf_token",
        value="",
        httponly=False,
        secure=settings.COOKIE_SECURE,
        samesite="strict",
        path="/",
        max_age=0
    )
    return {"detail": "Logged out successfully."}

@router.get("/auth/me", response_model=UserResponse)
def get_me(current_user: dict = Depends(get_current_user)):
    return build_user_response(current_user)

@router.get("/auth/security-posture", response_model=SecurityPostureResponse)
def get_security_posture(current_user: dict = Depends(get_current_user)):
    return SecurityPostureResponse.from_settings(settings)

@router.get("/auth/doctor-only")
def doctor_only_route(current_user: dict = Depends(RoleChecker(["doctor"]))):
    return {"detail": "Doctor access granted."}
