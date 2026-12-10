import uuid
import pytest
from fastapi.testclient import TestClient
from app.main import app

def test_get_users_me_unauthenticated_returns_401():
    client = TestClient(app)
    response = client.get("/users/me")
    assert response.status_code == 401
    assert "Not authenticated" in response.json()["detail"]

def test_get_users_me_patient():
    client = TestClient(app)
    email = f"patient_{uuid.uuid4().hex[:8]}@example.com"
    reg_payload = {
        "name": "Alice Patient",
        "email": email,
        "password": "SecurePassword#2026",
        "role": "patient",
        "date_of_birth": "1994-08-20",
        "blood_group": "O+"
    }
    reg_res = client.post("/auth/register", json=reg_payload)
    assert reg_res.status_code == 201

    me_res = client.get("/users/me")
    assert me_res.status_code == 200
    data = me_res.json()
    assert data["name"] == "Alice Patient"
    assert data["email"] == email
    assert data["role"] == "patient"
    assert data["date_of_birth"] == "1994-08-20"
    assert data["blood_group"] == "O+"
    assert "password_hash" not in data
    assert "password" not in data

def test_get_users_me_doctor():
    client = TestClient(app)
    email = f"doc_{uuid.uuid4().hex[:8]}@example.com"
    reg_payload = {
        "name": "Dr. Bob Clinician",
        "email": email,
        "password": "DoctorSecure#2026",
        "role": "doctor",
        "specialization": "Neurology",
        "license_number": "DOC-9921",
        "hospital_affiliation": "General Hospital"
    }
    reg_res = client.post("/auth/register", json=reg_payload)
    assert reg_res.status_code == 201

    me_res = client.get("/users/me")
    assert me_res.status_code == 200
    data = me_res.json()
    assert data["name"] == "Dr. Bob Clinician"
    assert data["email"] == email
    assert data["role"] == "doctor"
    assert data["specialization"] == "Neurology"
    assert data["license_number"] == "DOC-9921"
    assert data["hospital_or_clinic"] == "General Hospital"
    assert data["verification_status"] == "unverified"
    assert "password_hash" not in data

def test_put_users_me_unauthenticated_returns_401():
    client = TestClient(app)
    response = client.put("/users/me", json={"name": "New Name"})
    assert response.status_code == 401

def test_put_users_me_missing_csrf_returns_403():
    client = TestClient(app)
    email = f"patient_{uuid.uuid4().hex[:8]}@example.com"
    reg_payload = {
        "name": "Charlie Patient",
        "email": email,
        "password": "SecurePassword#2026",
        "role": "patient"
    }
    client.post("/auth/register", json=reg_payload)

    response = client.put("/users/me", json={"name": "Charlie Updated"})
    assert response.status_code == 403
    assert "CSRF" in response.json()["detail"]

def test_put_users_me_patient_updates_whitelisted_fields():
    client = TestClient(app)
    email = f"patient_{uuid.uuid4().hex[:8]}@example.com"
    reg_payload = {
        "name": "Dana Patient",
        "email": email,
        "password": "SecurePassword#2026",
        "role": "patient"
    }
    reg_res = client.post("/auth/register", json=reg_payload)
    csrf_token = reg_res.json()["csrf_token"]
    headers = {"X-CSRF-Token": csrf_token}

    update_payload = {
        "name": "Dana Vance",
        "phone": "+1-555-0199",
        "date_of_birth": "1991-03-12",
        "gender": "Female",
        "blood_group": "B+",
        "emergency_contact_name": "James Vance",
        "emergency_contact_phone": "+1-555-0198",
        "known_allergies": "Penicillin, Peanuts"
    }
    put_res = client.put("/users/me", json=update_payload, headers=headers)
    assert put_res.status_code == 200
    data = put_res.json()
    assert data["name"] == "Dana Vance"
    assert data["phone"] == "+1-555-0199"
    assert data["date_of_birth"] == "1991-03-12"
    assert data["gender"] == "Female"
    assert data["blood_group"] == "B+"
    assert data["emergency_contact_name"] == "James Vance"
    assert data["emergency_contact_phone"] == "+1-555-0198"
    assert data["known_allergies"] == "Penicillin, Peanuts"
    assert data["profile_updated_at"] is not None

    get_res = client.get("/users/me")
    assert get_res.status_code == 200
    get_data = get_res.json()
    assert get_data["name"] == "Dana Vance"
    assert get_data["known_allergies"] == "Penicillin, Peanuts"

def test_put_users_me_doctor_updates_whitelisted_fields():
    client = TestClient(app)
    email = f"doc_{uuid.uuid4().hex[:8]}@example.com"
    reg_payload = {
        "name": "Dr. Evan Wright",
        "email": email,
        "password": "DoctorSecure#2026",
        "role": "doctor"
    }
    reg_res = client.post("/auth/register", json=reg_payload)
    csrf_token = reg_res.json()["csrf_token"]
    headers = {"X-CSRF-Token": csrf_token}

    update_payload = {
        "name": "Dr. Evan A. Wright",
        "phone": "+1-555-0188",
        "specialization": "Pediatric Cardiology",
        "license_number": "LIC-882194",
        "hospital_or_clinic": "Children's Health Pavilion",
        "years_of_experience": 14,
        "bio": "Board-certified pediatric cardiologist specializing in congenital anomalies."
    }
    put_res = client.put("/users/me", json=update_payload, headers=headers)
    assert put_res.status_code == 200
    data = put_res.json()
    assert data["name"] == "Dr. Evan A. Wright"
    assert data["specialization"] == "Pediatric Cardiology"
    assert data["license_number"] == "LIC-882194"
    assert data["hospital_or_clinic"] == "Children's Health Pavilion"
    assert data["years_of_experience"] == 14
    assert data["bio"] == "Board-certified pediatric cardiologist specializing in congenital anomalies."

def test_put_users_me_forbidden_fields_rejected():
    client = TestClient(app)
    email = f"user_{uuid.uuid4().hex[:8]}@example.com"
    reg_payload = {
        "name": "Fiona Patient",
        "email": email,
        "password": "SecurePassword#2026",
        "role": "patient"
    }
    reg_res = client.post("/auth/register", json=reg_payload)
    csrf_token = reg_res.json()["csrf_token"]
    headers = {"X-CSRF-Token": csrf_token}

    for forbidden_key in ["role", "email", "password_hash", "_id", "public_key", "verification_status"]:
        payload = {"name": "Fiona Updated", forbidden_key: "malicious_value"}
        res = client.put("/users/me", json=payload, headers=headers)
        assert res.status_code == 400
        assert "strictly prohibited" in res.json()["detail"].lower()

    verify_res = client.get("/users/me")
    assert verify_res.json()["role"] == "patient"
    assert verify_res.json()["email"] == email

def test_put_users_me_invalid_field_values_rejected():
    client = TestClient(app)
    email = f"patient_{uuid.uuid4().hex[:8]}@example.com"
    reg_payload = {
        "name": "George Patient",
        "email": email,
        "password": "SecurePassword#2026",
        "role": "patient"
    }
    reg_res = client.post("/auth/register", json=reg_payload)
    csrf_token = reg_res.json()["csrf_token"]
    headers = {"X-CSRF-Token": csrf_token}

    res_bg = client.put("/users/me", json={"blood_group": "INVALID_BG"}, headers=headers)
    assert res_bg.status_code == 400
    assert "blood group" in res_bg.json()["detail"].lower()

    res_name = client.put("/users/me", json={"name": "A"}, headers=headers)
    assert res_name.status_code == 422

def test_put_users_me_password_flow():
    client = TestClient(app)
    email = f"patient_{uuid.uuid4().hex[:8]}@example.com"
    reg_payload = {
        "name": "Hannah Patient",
        "email": email,
        "password": "SecurePassword#2026",
        "role": "patient"
    }
    reg_res = client.post("/auth/register", json=reg_payload)
    csrf_token = reg_res.json()["csrf_token"]
    headers = {"X-CSRF-Token": csrf_token}

    res_wrong = client.put(
        "/users/me/password",
        json={"current_password": "WrongPassword#2026", "new_password": "BrandNewPass#2026"},
        headers=headers
    )
    assert res_wrong.status_code == 400
    assert "incorrect" in res_wrong.json()["detail"].lower()

    res_same = client.put(
        "/users/me/password",
        json={"current_password": "SecurePassword#2026", "new_password": "SecurePassword#2026"},
        headers=headers
    )
    assert res_same.status_code == 400
    assert "identical" in res_same.json()["detail"].lower()

    res_weak = client.put(
        "/users/me/password",
        json={"current_password": "SecurePassword#2026", "new_password": "Password123!"},
        headers=headers
    )
    assert res_weak.status_code == 400

    res_success = client.put(
        "/users/me/password",
        json={"current_password": "SecurePassword#2026", "new_password": "BrandNewPass#2026"},
        headers=headers
    )
    assert res_success.status_code == 200
    assert "success" in res_success.json()["status"]

    post_logout_me = client.get("/users/me")
    assert post_logout_me.status_code == 401

    login_old = client.post("/auth/login", json={"email": email, "password": "SecurePassword#2026"})
    assert login_old.status_code == 401

    login_new = client.post("/auth/login", json={"email": email, "password": "BrandNewPass#2026"})
    assert login_new.status_code == 200


def test_profile_rejects_immutable_security_fields():
    c = TestClient(app)
    email = f"immut_{uuid.uuid4().hex[:8]}@example.com"
    reg = c.post("/auth/register", json={
        "name": "Immutable Tester",
        "email": email,
        "password": "ImmutablePass#2026",
        "role": "patient"
    })
    assert reg.status_code == 201
    csrf = c.cookies.get("csrf_token")
    headers = {"X-CSRF-Token": csrf}

    res_tv = c.put("/users/me", json={"token_version": 99}, headers=headers)
    assert res_tv.status_code == 400

    res_fp = c.put("/users/me", json={"public_key_fingerprint": "deadbeef"}, headers=headers)
    assert res_fp.status_code == 400

