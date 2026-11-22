import uuid
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, status, Response, Request
from app.config import settings
from app.database import get_database
from app.models.user import (
    UserRegister,
    UserLogin,
    UserResponse,
    UserProfileUpdate,
    SecurityPostureResponse
)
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
    RoleChecker
)

router = APIRouter(tags=["auth"])

@router.post("/auth/register", status_code=status.HTTP_201_CREATED)
def register(user_data: UserRegister, response: Response, request: Request):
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
        "created_at": now_iso
    }
    db.users.insert_one(new_user)
    log_security_event("register_success", email_clean, "success", request, f"Role: {user_data.role}")

    csrf_token = generate_csrf_token()
    token_data = {
        "sub": user_id,
        "role": new_user["role"],
        "email": new_user["email"],
        "name": new_user["name"]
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
        "csrf_token": csrf_token,
        "access_token": access_token
    }

@router.post("/auth/login")
def login(login_data: UserLogin, response: Response, request: Request):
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
        "name": user["name"]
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
        "csrf_token": csrf_token,
        "access_token": access_token
    }

@router.post("/auth/logout", dependencies=[Depends(get_current_user), Depends(verify_csrf)])
def logout(response: Response, request: Request):
    log_security_event("logout", "session_ended", "success", request, "User logged out")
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
    return UserResponse(
        id=str(current_user["_id"]),
        name=current_user["name"],
        email=current_user["email"],
        role=current_user["role"],
        specialization=current_user.get("specialization"),
        license_number=current_user.get("license_number"),
        hospital_affiliation=current_user.get("hospital_affiliation") or current_user.get("hospital_name"),
        date_of_birth=current_user.get("date_of_birth") or current_user.get("dob"),
        blood_group=current_user.get("blood_group"),
        public_key=current_user.get("public_key"),
        public_key_fingerprint=current_user.get("public_key_fingerprint"),
        created_at=str(current_user.get("created_at", ""))
    )

@router.get("/auth/security-posture", response_model=SecurityPostureResponse)
def get_security_posture(current_user: dict = Depends(get_current_user)):
    return SecurityPostureResponse()

@router.get("/auth/doctor-only")
def doctor_only_route(current_user: dict = Depends(RoleChecker(["doctor"]))):
    return {"detail": "Doctor access granted."}

@router.put("/auth/profile", response_model=UserResponse, dependencies=[Depends(verify_csrf)])
def update_profile(
    profile_data: UserProfileUpdate,
    current_user: dict = Depends(get_current_user)
):
    if current_user["role"] != "patient":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: Only patients can edit their profile."
        )

    db = get_database()
    updates = {}
    if profile_data.name is not None and profile_data.name.strip():
        updates["name"] = profile_data.name.strip()
    if profile_data.phone is not None:
        updates["phone"] = profile_data.phone.strip() if profile_data.phone else None
    if profile_data.date_of_birth is not None or profile_data.dob is not None:
        updates["date_of_birth"] = (profile_data.date_of_birth or profile_data.dob).strip()
    if profile_data.gender is not None:
        updates["gender"] = profile_data.gender.strip() if profile_data.gender else None
    if profile_data.blood_group is not None:
        updates["blood_group"] = profile_data.blood_group.strip() if profile_data.blood_group else None

    if updates:
        db.users.update_one({"_id": current_user["_id"]}, {"$set": updates})

    updated_user = db.users.find_one({"_id": current_user["_id"]})
    if not updated_user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")

    return UserResponse(
        id=str(updated_user["_id"]),
        name=updated_user["name"],
        email=updated_user["email"],
        role=updated_user["role"],
        specialization=updated_user.get("specialization"),
        license_number=updated_user.get("license_number"),
        hospital_affiliation=updated_user.get("hospital_affiliation"),
        date_of_birth=updated_user.get("date_of_birth"),
        blood_group=updated_user.get("blood_group"),
        public_key=updated_user.get("public_key"),
        public_key_fingerprint=updated_user.get("public_key_fingerprint"),
        created_at=str(updated_user.get("created_at", ""))
    )
