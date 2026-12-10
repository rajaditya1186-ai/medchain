import uuid
from datetime import datetime, timedelta, timezone
import jwt
import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.config import settings
from app.database import get_database

def test_p2_t01_register_patient_cookies():
    c = TestClient(app)
    email = f"patient_{uuid.uuid4().hex[:8]}@example.com"
    payload = {
        "name": "Jane Patient",
        "email": email,
        "password": "SecurePassword#2026",
        "role": "patient",
        "date_of_birth": "1990-05-15",
        "blood_group": "O+"
    }
    response = c.post("/auth/register", json=payload)
    assert response.status_code == 201
    data = response.json()
    assert data["role"] == "patient"
    assert "access_token" in response.cookies
    assert "csrf_token" in response.cookies
    assert data["csrf_token"] == response.cookies["csrf_token"]

def test_p2_t02_register_doctor():
    c = TestClient(app)
    email = f"doctor_{uuid.uuid4().hex[:8]}@hospital.org"
    payload = {
        "name": "Dr. Sarah Clinician",
        "email": email,
        "password": "DrSecurePassword#2026",
        "role": "doctor",
        "specialization": "Cardiology",
        "license_number": "MED-784920",
        "hospital_affiliation": "Metropolitan Medical Center"
    }
    response = c.post("/auth/register", json=payload)
    assert response.status_code == 201
    data = response.json()
    assert data["role"] == "doctor"
    assert "access_token" in response.cookies
    assert "csrf_token" in response.cookies

def test_p2_t03_register_blocklist_password():
    c = TestClient(app)
    email = f"test_{uuid.uuid4().hex[:8]}@example.com"
    payload = {
        "name": "Blocklist Tester",
        "email": email,
        "password": "Password123!",
        "role": "patient"
    }
    response = c.post("/auth/register", json=payload)
    assert response.status_code == 400
    data = response.json()
    assert "detail" in data
    assert "blocklist" in data["detail"].lower() or "compromised" in data["detail"].lower()

def test_p2_t04_register_short_password():
    c = TestClient(app)
    email = f"test_{uuid.uuid4().hex[:8]}@example.com"
    payload = {
        "name": "Short Password Tester",
        "email": email,
        "password": "Ab1!xyz",
        "role": "patient"
    }
    response = c.post("/auth/register", json=payload)
    assert response.status_code in [400, 422]
    data = response.json()
    assert "detail" in data

def test_p2_t05_account_lockout_after_five_failed_attempts():
    c = TestClient(app)
    email = f"lockout_{uuid.uuid4().hex[:8]}@example.com"
    reg_payload = {
        "name": "Lockout Victim",
        "email": email,
        "password": "CorrectPassword#2026",
        "role": "patient"
    }
    res_reg = c.post("/auth/register", json=reg_payload)
    assert res_reg.status_code == 201

    for attempt in range(1, 6):
        res_fail = c.post("/auth/login", json={"email": email, "password": "WrongPassword!999"})
        if attempt < 5:
            assert res_fail.status_code == 401
        else:
            assert res_fail.status_code in [401, 429]

    res_sixth = c.post("/auth/login", json={"email": email, "password": "CorrectPassword#2026"})
    assert res_sixth.status_code == 429
    data = res_sixth.json()
    assert "detail" in data
    assert "locked" in data["detail"].lower()

    db = get_database()
    lockout_log = db.security_audit_logs.find_one({"event_type": "account_lockout", "user_email": email.lower()})
    assert lockout_log is not None
    assert "CorrectPassword#2026" not in str(lockout_log)
    assert "WrongPassword!999" not in str(lockout_log)

def test_p2_t06_user_document_has_bcrypt_hash():
    c = TestClient(app)
    email = f"audit_bcrypt_{uuid.uuid4().hex[:8]}@example.com"
    raw_pwd = "AuditSecretPass#2026"
    payload = {
        "name": "Audit Target",
        "email": email,
        "password": raw_pwd,
        "role": "patient"
    }
    res_reg = c.post("/auth/register", json=payload)
    assert res_reg.status_code == 201

    db = get_database()
    user_doc = db.users.find_one({"email": email.lower()})
    assert user_doc is not None
    assert "password_hash" in user_doc
    assert user_doc["password_hash"].startswith("$2b$")
    assert "password" not in user_doc
    assert raw_pwd not in str(user_doc)

def test_p2_t07_login_roles():
    c = TestClient(app)
    p_email = f"patient_role_{uuid.uuid4().hex[:8]}@example.com"
    c.post("/auth/register", json={
        "name": "Patient Role",
        "email": p_email,
        "password": "RolePatientPass#2026",
        "role": "patient"
    })

    d_email = f"doctor_role_{uuid.uuid4().hex[:8]}@hospital.org"
    c.post("/auth/register", json={
        "name": "Doctor Role",
        "email": d_email,
        "password": "RoleDoctorPass#2026",
        "role": "doctor"
    })

    res_p_login = c.post("/auth/login", json={"email": p_email, "password": "RolePatientPass#2026"})
    assert res_p_login.status_code == 200
    assert res_p_login.json()["role"] == "patient"

    res_d_login = c.post("/auth/login", json={"email": d_email, "password": "RoleDoctorPass#2026"})
    assert res_d_login.status_code == 200
    assert res_d_login.json()["role"] == "doctor"

def test_p2_t08_patient_forbidden_on_doctor_route():
    c = TestClient(app)
    p_email = f"patient_access_{uuid.uuid4().hex[:8]}@example.com"
    res_reg = c.post("/auth/register", json={
        "name": "Patient Unauthorized",
        "email": p_email,
        "password": "PatientAuthPass#2026",
        "role": "patient"
    })
    assert res_reg.status_code == 201

    res_doc_call = c.get("/auth/doctor-only")
    assert res_doc_call.status_code == 403

def test_p2_t09_auth_me_token_rejections():
    c = TestClient(app)
    res_no_cookie = c.get("/auth/me")
    assert res_no_cookie.status_code == 401

    c_tampered = TestClient(app)
    c_tampered.cookies.set("access_token", "tampered.jwt.token")
    res_tampered = c_tampered.get("/auth/me")
    assert res_tampered.status_code == 401

    c_expired = TestClient(app)
    now = datetime.now(timezone.utc)
    expired_payload = {
        "sub": "some-user-id",
        "role": "patient",
        "iat": int((now - timedelta(hours=2)).timestamp()),
        "exp": int((now - timedelta(hours=1)).timestamp()),
        "csrf_token": "expired_csrf"
    }
    expired_token = jwt.encode(expired_payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)
    c_expired.cookies.set("access_token", expired_token)
    res_expired = c_expired.get("/auth/me")
    assert res_expired.status_code == 401

def test_p2_t10_logout_csrf_rejection():
    c = TestClient(app)
    email = f"csrf_test_{uuid.uuid4().hex[:8]}@example.com"
    res_reg = c.post("/auth/register", json={
        "name": "CSRF Tester",
        "email": email,
        "password": "CsrfTestPass#2026",
        "role": "patient"
    })
    assert res_reg.status_code == 201

    res_no_csrf = c.post("/auth/logout")
    assert res_no_csrf.status_code == 403

    res_wrong_csrf = c.post("/auth/logout", headers={"X-CSRF-Token": "completely_wrong_csrf_token"})
    assert res_wrong_csrf.status_code == 403

def test_p2_t11_logout_csrf_success():
    c = TestClient(app)
    email = f"csrf_success_{uuid.uuid4().hex[:8]}@example.com"
    res_reg = c.post("/auth/register", json={
        "name": "CSRF Success",
        "email": email,
        "password": "CsrfSuccessPass#2026",
        "role": "patient"
    })
    assert res_reg.status_code == 201

    csrf_token = res_reg.json()["csrf_token"]
    assert csrf_token == c.cookies.get("csrf_token")

    res_logout = c.post("/auth/logout", headers={"X-CSRF-Token": csrf_token})
    assert res_logout.status_code == 200
    assert "logged out" in res_logout.json()["detail"].lower()

    set_cookie_header = res_logout.headers.get("set-cookie", "")
    assert "access_token" in set_cookie_header
    assert "csrf_token" in set_cookie_header
    assert "max-age=0" in set_cookie_header.lower() or "expires=" in set_cookie_header.lower()

    res_after = c.get("/auth/me")
    assert res_after.status_code == 401

def test_p2_t12_identical_401_for_unknown_email_and_wrong_password():
    c = TestClient(app)
    real_email = f"real_user_{uuid.uuid4().hex[:8]}@example.com"
    c.post("/auth/register", json={
        "name": "Real User",
        "email": real_email,
        "password": "RealSecretPass#2026",
        "role": "patient"
    })

    res_unknown = c.post("/auth/login", json={
        "email": "completely_unknown_user_9999@example.com",
        "password": "AnyRandomPassword#2026"
    })
    assert res_unknown.status_code == 401

    res_wrong_pwd = c.post("/auth/login", json={
        "email": real_email,
        "password": "WrongPasswordAttempt#2026"
    })
    assert res_wrong_pwd.status_code == 401

    assert res_unknown.json()["detail"] == res_wrong_pwd.json()["detail"]
    assert res_unknown.json()["detail"] == "Invalid email or password."

def test_p2_security_posture():
    c = TestClient(app)
    res_unauth = c.get("/auth/security-posture")
    assert res_unauth.status_code == 401

    email = f"posture_{uuid.uuid4().hex[:8]}@example.com"
    c.post("/auth/register", json={
        "name": "Posture Tester",
        "email": email,
        "password": "PostureSecret#2026",
        "role": "patient"
    })

    res = c.get("/auth/security-posture")
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "operational"
    assert data["password_policy"]["disclosure"] == "project password policy (blocklist screening per NIST SP 800-63B-4)"
    assert data["csrf_policy"]["strategy"] == "stateless_double_submit"
    assert data["lockout_policy"]["max_failed_attempts"] == 5

def test_p2_invalid_role_registration_rejected():
    c = TestClient(app)
    res = c.post("/auth/register", json={
        "name": "Invalid Role Tester",
        "email": f"badrole_{uuid.uuid4().hex[:8]}@example.com",
        "password": "SecurePassword#2026",
        "role": "admin"
    })
    assert res.status_code == 422

def test_p2_password_email_local_part_rejected():
    c = TestClient(app)
    email = f"johndoe_{uuid.uuid4().hex[:8]}@example.com"
    local_part = email.split("@")[0]
    res = c.post("/auth/register", json={
        "name": "John Doe",
        "email": email,
        "password": f"My{local_part}#2026",
        "role": "patient"
    })
    assert res.status_code == 400
    assert "Password cannot contain parts of your email address." in res.json()["detail"]

def test_p2_csrf_jwt_claim_mismatch_returns_403():
    c = TestClient(app)
    email = f"csrfmismatch_{uuid.uuid4().hex[:8]}@example.com"
    reg_res = c.post("/auth/register", json={
        "name": "CSRF Mismatch Tester",
        "email": email,
        "password": "CSRFSecurePass#2026",
        "role": "patient"
    })
    assert reg_res.status_code == 201

    fake_csrf = "fake_csrf_token_mismatched_with_claim"
    c.cookies.set("csrf_token", fake_csrf)
    res = c.post("/auth/logout", headers={"X-CSRF-Token": fake_csrf})
    assert res.status_code == 403
    assert "CSRF verification failed" in res.json()["detail"]


def test_p2_bearer_header_without_cookie_rejected():
    c = TestClient(app)
    email = f"bearer_{uuid.uuid4().hex[:8]}@example.com"
    reg_res = c.post("/auth/register", json={
        "name": "Bearer Reject User",
        "email": email,
        "password": "BearerRejectPass#2026",
        "role": "patient"
    })
    assert reg_res.status_code == 201
    token = c.cookies.get("access_token")
    assert token

    stateless = TestClient(app)
    res = stateless.get("/users/me", headers={"Authorization": f"Bearer {token}"})
    assert res.status_code == 401


def test_p2_register_invalid_blood_group_rejected():
    c = TestClient(app)
    res = c.post("/auth/register", json={
        "name": "Bad Blood Group",
        "email": f"badbg_{uuid.uuid4().hex[:8]}@example.com",
        "password": "ValidPassword#2026",
        "role": "patient",
        "blood_group": "X+"
    })
    assert res.status_code == 422


def test_p2_ip_rate_limit_enforced(monkeypatch):
    from app.config import settings
    from app.utils.security import clear_ip_rate_limits

    c = TestClient(app)
    clear_ip_rate_limits()
    monkeypatch.setattr(settings, "AUTH_IP_RATE_LIMIT_MAX_REQUESTS", 3)
    try:
        for _ in range(3):
            r = c.post("/auth/login", json={"email": "nobody_rl@example.com", "password": "WrongPassword#1"})
            assert r.status_code == 401
        blocked = c.post("/auth/login", json={"email": "nobody_rl@example.com", "password": "WrongPassword#1"})
        assert blocked.status_code == 429
    finally:
        clear_ip_rate_limits()


def test_logout_invalidates_pre_logout_jwt_via_token_version():
    """Calling /auth/logout increments token_version and invalidates prior JWT cookies."""
    import uuid
    from fastapi.testclient import TestClient
    from app.main import app

    c = TestClient(app)
    reg = c.post("/auth/register", json={
        "name": "Logout Version User",
        "email": f"logout_tv_{uuid.uuid4().hex[:8]}@example.com",
        "password": "LogoutPass#2026",
        "role": "patient",
    })
    assert reg.status_code == 201
    csrf = reg.json()["csrf_token"]
    saved_cookies = {k: v for k, v in c.cookies.items()}

    assert c.get("/auth/me").status_code == 200

    out = c.post("/auth/logout", headers={"X-CSRF-Token": csrf})
    assert out.status_code == 200

    stale = TestClient(app)
    for k, v in saved_cookies.items():
        stale.cookies.set(k, v)
    assert stale.get("/auth/me").status_code == 401

