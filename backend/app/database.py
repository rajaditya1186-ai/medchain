import copy
import logging
import threading
import uuid
from typing import Dict, Any, List, Optional
from pymongo import MongoClient
from pymongo.errors import DuplicateKeyError
from app.config import settings

logger = logging.getLogger(__name__)

class InsertResult:
    def __init__(self, inserted_id: Any):
        self.inserted_id = inserted_id

class DeleteResult:
    def __init__(self, deleted_count: int = 0):
        self.deleted_count = deleted_count

class UpdateResult:
    def __init__(self, matched_count: int = 0, modified_count: int = 0, upserted_id: Any = None):
        self.matched_count = matched_count
        self.modified_count = modified_count
        self.upserted_id = upserted_id

class InMemoryCursor:
    def __init__(self, docs: List[Dict[str, Any]]):
        self._docs = docs

    def sort(self, field: str, direction: int = 1):
        def sort_key(doc):
            val = doc.get(field)
            return (val is not None, val)
        self._docs.sort(key=sort_key, reverse=(direction < 0))
        return self

    def limit(self, count: int):
        self._docs = self._docs[:count]
        return self

    def __iter__(self):
        return iter(self._docs)

    def __len__(self):
        return len(self._docs)

class InMemoryCollection:
    def __init__(self, name: str):
        self.name = name
        self.docs: List[Dict[str, Any]] = []
        self._unique_fields: set = set()
        self._lock = threading.Lock()

    def create_index(self, keys, unique: bool = False, **kwargs):
        if unique and isinstance(keys, str):
            self._unique_fields.add(keys)
        elif unique and isinstance(keys, list) and len(keys) == 1:
            self._unique_fields.add(keys[0][0])
        return str(keys)

    @staticmethod
    def _match_operator(doc: Dict[str, Any], key: str, expected: Dict[str, Any], recurse_fn=None) -> bool:
        exists_in_doc = key in doc
        actual = doc.get(key)
        if "$not" in expected and isinstance(expected["$not"], dict):
            sub_not = expected["$not"]
            if recurse_fn is not None:
                if "$elemMatch" in sub_not and isinstance(actual, list):
                    if any(recurse_fn(item, sub_not["$elemMatch"]) for item in actual if isinstance(item, dict)):
                        return False
                elif InMemoryCollection._match_operator(doc, key, sub_not, recurse_fn=recurse_fn):
                    return False
        if "$elemMatch" in expected and isinstance(expected["$elemMatch"], dict):
            if not isinstance(actual, list) or recurse_fn is None:
                return False
            if not any(recurse_fn(item, expected["$elemMatch"]) for item in actual if isinstance(item, dict)):
                return False
        if "$exists" in expected:
            want_exists = bool(expected["$exists"])
            if exists_in_doc != want_exists:
                return False
        if "$ne" in expected and actual == expected["$ne"]:
            return False
        try:
            if "$gt" in expected and (actual is None or actual <= expected["$gt"]):
                return False
            if "$gte" in expected and (actual is None or actual < expected["$gte"]):
                return False
            if "$lt" in expected and (actual is None or actual >= expected["$lt"]):
                return False
            if "$lte" in expected and (actual is None or actual > expected["$lte"]):
                return False
        except TypeError:
            return False
        if "$in" in expected and (actual not in expected["$in"]):
            return False
        if "$nin" in expected and (actual in expected["$nin"]):
            return False
        return True

    def _matches(self, doc: Dict[str, Any], query: Dict[str, Any]) -> bool:
        if not query:
            return True
        for key, expected in query.items():
            if key == "$or" and isinstance(expected, list):
                if not any(self._matches(doc, q) for q in expected):
                    return False
                continue
            if key == "$and" and isinstance(expected, list):
                if not all(self._matches(doc, q) for q in expected):
                    return False
                continue
            if "." in key:
                field, sub = key.split(".", 1)
                val = doc.get(field)
                if isinstance(val, list):
                    matched_item = False
                    for item in val:
                        if isinstance(item, dict):
                            if isinstance(expected, dict):
                                if self._match_operator(item, sub, expected, recurse_fn=self._matches):
                                    matched_item = True
                                    break
                            elif item.get(sub) == expected:
                                matched_item = True
                                break
                    if not matched_item:
                        return False
                elif isinstance(val, dict):
                    if isinstance(expected, dict):
                        if not self._match_operator(val, sub, expected, recurse_fn=self._matches):
                            return False
                    elif val.get(sub) != expected:
                        return False
                else:
                    return False
            else:
                if isinstance(expected, dict):
                    if not self._match_operator(doc, key, expected, recurse_fn=self._matches):
                        return False
                elif doc.get(key) != expected:
                    return False
        return True

    @staticmethod
    def _apply_projection(doc: Dict[str, Any], projection: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        if not projection:
            return copy.deepcopy(doc)
        include_keys = {k for k, v in projection.items() if v}
        exclude_keys = {k for k, v in projection.items() if not v}
        if include_keys:
            out = {k: copy.deepcopy(v) for k, v in doc.items() if k in include_keys or k == "_id"}
            if projection.get("_id") == 0:
                out.pop("_id", None)
            return out
        return {k: copy.deepcopy(v) for k, v in doc.items() if k not in exclude_keys}

    def insert_one(self, doc: Dict[str, Any]):
        copied = copy.deepcopy(doc)
        with self._lock:
            if "_id" not in copied:
                copied["_id"] = str(uuid.uuid4())
            else:
                for existing in self.docs:
                    if str(existing.get("_id")) == str(copied["_id"]):
                        raise DuplicateKeyError(f"Duplicate key _id: {copied['_id']}")
            for ufield in self._unique_fields:
                val = copied.get(ufield)
                if val is not None:
                    for existing in self.docs:
                        if existing.get(ufield) == val:
                            raise DuplicateKeyError(f"Duplicate key {ufield}: {val}")
            self.docs.append(copied)
        return InsertResult(copied["_id"])

    def find_one(self, query: Optional[Dict[str, Any]] = None, projection: Optional[Dict[str, Any]] = None):
        with self._lock:
            for doc in self.docs:
                if self._matches(doc, query or {}):
                    return self._apply_projection(doc, projection)
        return None

    def find(self, query: Optional[Dict[str, Any]] = None, projection: Optional[Dict[str, Any]] = None):
        with self._lock:
            matched = [
                self._apply_projection(d, projection)
                for d in self.docs
                if self._matches(d, query or {})
            ]
        return InMemoryCursor(matched)

    def update_one(self, query: Dict[str, Any], update: Dict[str, Any], upsert: bool = False):
        with self._lock:
            for i, doc in enumerate(self.docs):
                if self._matches(doc, query):
                    if "$set" in update:
                        for k, v in update["$set"].items():
                            if ".$." in k:
                                arr_key, field_key = k.split(".$.", 1)
                                arr = self.docs[i].get(arr_key, [])
                                sub_filter = None
                                target_val = None
                                for qk, qv in query.items():
                                    if qk.startswith(arr_key + "."):
                                        sub_filter = qk[len(arr_key) + 1:]
                                        target_val = qv
                                        break
                                for item in arr:
                                    if isinstance(item, dict):
                                        if sub_filter is None or item.get(sub_filter) == target_val:
                                            item[field_key] = v
                                            break
                            else:
                                self.docs[i][k] = v
                    if "$push" in update:
                        for k, v in update["$push"].items():
                            existing_arr = self.docs[i].get(k)
                            if not isinstance(existing_arr, list):
                                existing_arr = []
                            existing_arr.append(v)
                            self.docs[i][k] = existing_arr
                    if "$inc" in update:
                        for k, v in update["$inc"].items():
                            self.docs[i][k] = (self.docs[i].get(k) or 0) + v
                    return UpdateResult(matched_count=1, modified_count=1)
            if upsert:
                new_doc = {}
                for k, v in query.items():
                    if not k.startswith("$"):
                        new_doc[k] = v
                if "$set" in update:
                    new_doc.update(update["$set"])
                if "_id" not in new_doc:
                    new_doc["_id"] = str(uuid.uuid4())
                self.docs.append(new_doc)
                return UpdateResult(matched_count=0, modified_count=1, upserted_id=new_doc["_id"])
        return UpdateResult(matched_count=0, modified_count=0)

    def delete_one(self, query: Dict[str, Any]):
        with self._lock:
            for i, doc in enumerate(self.docs):
                if self._matches(doc, query):
                    del self.docs[i]
                    return DeleteResult(1)
        return DeleteResult(0)

    def delete_many(self, query: Dict[str, Any]):
        with self._lock:
            before = len(self.docs)
            self.docs = [d for d in self.docs if not self._matches(d, query)]
            return DeleteResult(before - len(self.docs))

    def count_documents(self, query: Optional[Dict[str, Any]] = None) -> int:
        with self._lock:
            return sum(1 for d in self.docs if self._matches(d, query or {}))

class AdminCommandMock:
    def command(self, cmd: str):
        return {"ok": 1.0}

class InMemoryClient:
    def __init__(self):
        self.admin = AdminCommandMock()

class ResilientInMemoryDB:
    def __init__(self):
        self.client = InMemoryClient()
        self._collections: Dict[str, InMemoryCollection] = {}

    def __getattr__(self, name: str) -> InMemoryCollection:
        if name not in self._collections:
            self._collections[name] = InMemoryCollection(name)
        return self._collections[name]

    def __getitem__(self, name: str) -> InMemoryCollection:
        return self.__getattr__(name)

    def list_collection_names(self) -> List[str]:
        return list(self._collections.keys())

class DatabaseConnection:
    def __init__(self):
        self.client = None
        self.db = None
        self.is_in_memory: bool = False

db_connection = DatabaseConnection()

def ensure_indexes(db) -> None:
    if db is None:
        return
    try:
        db.users.create_index("email", unique=True)
        db.records.create_index("owner_id")
        db.records.create_index("uploaded_at")
        db.records.create_index("key_envelopes.recipient_user_id")
        db.records.create_index("access_requests.doctor_id")
        db.zkp_nullifiers.create_index("nullifier", unique=True)
        db.emergency_grants.create_index([("doctor_id", 1), ("record_id", 1)])
        db.document_access_logs.create_index([("patient_id", 1), ("accessed_at", -1)])
        db.document_access_logs.create_index([("record_id", 1), ("accessed_at", -1)])
        db.security_audit_logs.create_index("timestamp")
    except Exception as exc:
        logger.warning("Index creation skipped or partial: %s", exc)

def connect_to_mongo():
    try:
        client = MongoClient(
            settings.MONGO_URI,
            serverSelectionTimeoutMS=5000,
            connectTimeoutMS=5000,
            socketTimeoutMS=5000
        )
        client.admin.command("ping")
        db_connection.client = client
        db_connection.db = client[settings.MONGO_DB_NAME]
        db_connection.is_in_memory = False
        ensure_indexes(db_connection.db)
        logger.info("Connected to MongoDB successfully.")
    except Exception as e:
        if settings.ALLOW_INMEMORY_DB_FALLBACK:
            logger.warning("MongoDB offline, activating ResilientInMemoryDB fallback: %s", e)
            db_connection.client = InMemoryClient()
            db_connection.db = ResilientInMemoryDB()
            db_connection.is_in_memory = True
            ensure_indexes(db_connection.db)
        else:
            raise RuntimeError(f"Could not connect to MongoDB and fallback is disabled: {e}")

def close_mongo_connection():
    if db_connection.client and not db_connection.is_in_memory:
        try:
            db_connection.client.close()
        except Exception:
            pass

def get_database():
    if db_connection.db is None:
        connect_to_mongo()
    return db_connection.db

def get_database_status() -> str:
    if db_connection.is_in_memory or db_connection.db is None:
        return "in-memory-fallback"
    try:
        if db_connection.client:
            db_connection.client.admin.command("ping")
            return "mongodb"
    except Exception:
        pass
    return "in-memory-fallback"
