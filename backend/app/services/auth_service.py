from datetime import datetime
from bson import ObjectId
from app.database import get_database
from app.utils.security import get_password_hash, verify_password

class AuthService:
    def create_user(self, user_data: dict) -> dict:
        db = get_database()
        password_hash = get_password_hash(user_data["password"])
        new_user = {
            "name": user_data["name"],
            "email": user_data["email"].lower(),
            "password_hash": password_hash,
            "role": user_data["role"],
            "phone": user_data.get("phone"),
            "dob": user_data.get("dob"),
            "gender": user_data.get("gender"),
            "blood_group": user_data.get("blood_group"),
            "specialization": user_data.get("specialization"),
            "license_number": user_data.get("license_number"),
            "hospital_name": user_data.get("hospital_name"),
            "public_key": None,
            "created_at": datetime.utcnow()
        }
        result = db.users.insert_one(new_user)
        new_user["_id"] = result.inserted_id
        return new_user

    def authenticate_user(self, email: str, password: str) -> dict:
        db = get_database()
        user = db.users.find_one({"email": email.lower()})
        if not user:
            return None
        if not verify_password(password, user["password_hash"]):
            return None
        return user

    def register_doctor_public_key(self, doctor_id: str, public_key: str) -> bool:
        db = get_database()
        try:
            filter_query = {"_id": ObjectId(doctor_id)}
        except Exception:
            filter_query = {"_id": doctor_id}
        result = db.users.update_one(
            filter_query,
            {"$set": {
                "public_key": public_key,
                "public_key_registered_at": datetime.utcnow()
            }}
        )
        return result.modified_count > 0 or result.matched_count > 0

    def get_doctor_by_id(self, doctor_id: str) -> dict:
        db = get_database()
        try:
            return db.users.find_one({"_id": ObjectId(doctor_id)})
        except Exception:
            return db.users.find_one({"_id": doctor_id})

    def list_doctors(self) -> list:
        db = get_database()
        cursor = db.users.find({"role": "doctor"})
        doctors = []
        for doc in cursor:
            doctors.append({
                "id": str(doc["_id"]),
                "name": doc.get("name"),
                "email": doc.get("email"),
                "specialization": doc.get("specialization", "General Practice"),
                "hospital_name": doc.get("hospital_name", "Affiliated Hospital"),
                "has_public_key": bool(doc.get("public_key")),
                "public_key": doc.get("public_key")
            })
        return doctors

auth_service = AuthService()
