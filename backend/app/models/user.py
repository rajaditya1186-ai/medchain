from typing import Optional, Any
from pydantic import BaseModel, EmailStr, Field, field_validator

VALID_BLOOD_GROUPS = {"A+", "A-", "B+", "B-", "AB+", "AB-", "O+", "O-"}

class UserRegister(BaseModel):
    name: str = Field(..., min_length=2, max_length=100)
    email: EmailStr
    password: str = Field(..., min_length=8, max_length=128)
    role: str = Field(..., pattern="^(patient|doctor)$")
    specialization: Optional[str] = Field(None, max_length=100)
    license_number: Optional[str] = Field(None, max_length=50)
    hospital_affiliation: Optional[str] = Field(None, max_length=120)
    hospital_name: Optional[str] = Field(None, max_length=120)
    date_of_birth: Optional[str] = Field(None, max_length=25)
    dob: Optional[str] = Field(None, max_length=25)
    blood_group: Optional[str] = Field(None, max_length=10)
    phone: Optional[str] = Field(None, max_length=25)
    gender: Optional[str] = Field(None, max_length=30)

    @field_validator(
        "specialization",
        "license_number",
        "hospital_affiliation",
        "hospital_name",
        "date_of_birth",
        "dob",
        "phone",
        "gender",
    )
    @classmethod
    def strip_optional_text(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned if cleaned else None

    @field_validator("blood_group")
    @classmethod
    def validate_optional_blood_group(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        cleaned = value.strip().upper()
        if not cleaned:
            return None
        if cleaned not in VALID_BLOOD_GROUPS:
            raise ValueError("Invalid blood group format. Permitted values: A+, A-, B+, B-, AB+, AB-, O+, O-.")
        return cleaned

class UserLogin(BaseModel):
    email: EmailStr
    password: str = Field(..., min_length=1, max_length=128)

class UserProfileUpdateRequest(BaseModel):
    name: Optional[str] = Field(None, min_length=2, max_length=100)
    phone: Optional[str] = Field(None, max_length=25)
    date_of_birth: Optional[str] = Field(None, max_length=25)
    dob: Optional[str] = Field(None, max_length=25)
    gender: Optional[str] = Field(None, max_length=30)
    blood_group: Optional[str] = Field(None, max_length=10)
    emergency_contact_name: Optional[str] = Field(None, max_length=100)
    emergency_contact_phone: Optional[str] = Field(None, max_length=25)
    known_allergies: Optional[str] = Field(None, max_length=500)
    specialization: Optional[str] = Field(None, max_length=100)
    license_number: Optional[str] = Field(None, max_length=50)
    hospital_or_clinic: Optional[str] = Field(None, max_length=120)
    hospital_affiliation: Optional[str] = Field(None, max_length=120)
    years_of_experience: Optional[int] = Field(None, ge=0, le=70)
    bio: Optional[str] = Field(None, max_length=500)
    role: Optional[str] = None
    email: Optional[str] = None
    password_hash: Optional[str] = None
    password: Optional[str] = None
    verification_status: Optional[str] = None
    public_key: Optional[str] = None

UserProfileUpdate = UserProfileUpdateRequest

class ChangePasswordRequest(BaseModel):
    current_password: str = Field(..., min_length=1, max_length=128)
    new_password: str = Field(..., min_length=8, max_length=128)

class UserResponse(BaseModel):
    id: str
    name: str
    email: EmailStr
    role: str
    phone: Optional[str] = None
    created_at: str
    profile_updated_at: Optional[str] = None
    public_key: Optional[str] = None
    public_key_fingerprint: Optional[str] = None
    date_of_birth: Optional[str] = None
    dob: Optional[str] = None
    gender: Optional[str] = None
    blood_group: Optional[str] = None
    emergency_contact_name: Optional[str] = None
    emergency_contact_phone: Optional[str] = None
    known_allergies: Optional[str] = None
    specialization: Optional[str] = None
    license_number: Optional[str] = None
    hospital_or_clinic: Optional[str] = None
    hospital_affiliation: Optional[str] = None
    years_of_experience: Optional[int] = None
    bio: Optional[str] = None
    verification_status: str = "unverified"

class PasswordPolicyInfo(BaseModel):
    min_length: int = 8
    max_length: int = 128
    require_uppercase: bool = True
    require_lowercase: bool = True
    require_digit: bool = True
    require_symbol: bool = True
    blocklist_screening: str = "NIST SP 800-63B-4 aligned"
    disallow_email_local_part: bool = True
    disclosure: str = "project password policy (blocklist screening per NIST SP 800-63B-4)"

class LockoutPolicyInfo(BaseModel):
    max_failed_attempts: int = 5
    lockout_duration_minutes: int = 15

class SessionPolicyInfo(BaseModel):
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 60
    cookie_httponly: bool = True
    cookie_samesite: str = "Strict"
    cookie_secure: bool = False

class CsrfPolicyInfo(BaseModel):
    strategy: str = "stateless_double_submit"
    header_name: str = "X-CSRF-Token"
    cookie_name: str = "csrf_token"
    jwt_claim_bound: bool = True

class SecurityPostureResponse(BaseModel):
    status: str = "operational"
    password_policy: PasswordPolicyInfo = Field(default_factory=PasswordPolicyInfo)
    lockout_policy: LockoutPolicyInfo = Field(default_factory=LockoutPolicyInfo)
    session_policy: SessionPolicyInfo = Field(default_factory=SessionPolicyInfo)
    csrf_policy: CsrfPolicyInfo = Field(default_factory=CsrfPolicyInfo)

    @classmethod
    def from_settings(cls, settings_obj: Any) -> "SecurityPostureResponse":
        return cls(
            password_policy=PasswordPolicyInfo(),
            lockout_policy=LockoutPolicyInfo(
                max_failed_attempts=settings_obj.LOGIN_MAX_FAILURES,
                lockout_duration_minutes=settings_obj.LOCKOUT_MINUTES,
            ),
            session_policy=SessionPolicyInfo(
                jwt_algorithm=settings_obj.JWT_ALGORITHM,
                access_token_expire_minutes=settings_obj.ACCESS_TOKEN_EXPIRE_MINUTES,
                cookie_secure=settings_obj.COOKIE_SECURE,
            ),
            csrf_policy=CsrfPolicyInfo(),
        )
