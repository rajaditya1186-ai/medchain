import logging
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

    def _matches(self, doc: Dict[str, Any], query: Dict[str, Any]) -> bool:
        if not query:
            return True
        for key, expected in query.items():
            if key == "$or" and isinstance(expected, list):
                if not any(self._matches(doc, q) for q in expected):
                    return False
                continue
            if "." in key:
                field, sub = key.split(".", 1)
                val = doc.get(field)
                if isinstance(val, list):
                    sub_vals = [item.get(sub) for item in val if isinstance(item, dict)]
                    if expected not in sub_vals:
                        return False
                elif isinstance(val, dict):
                    if val.get(sub) != expected:
                        return False
                else:
                    return False
            else:
                actual = doc.get(key)
                if isinstance(expected, dict):
                    if "$gt" in expected and (actual is None or actual <= expected["$gt"]):
                        return False
                    if "$in" in expected and (actual not in expected["$in"]):
                        return False
                elif actual != expected:
                    return False
        return True

    def insert_one(self, doc: Dict[str, Any]):
        copied = dict(doc)
        if "_id" not in copied:
            import uuid
            copied["_id"] = str(uuid.uuid4())
        else:
            for existing in self.docs:
                if str(existing.get("_id")) == str(copied["_id"]):
                    raise DuplicateKeyError(f"Duplicate key _id: {copied['_id']}")
        self.docs.append(copied)
        return InsertResult(copied["_id"])

    def find_one(self, query: Optional[Dict[str, Any]] = None):
        for doc in self.docs:
            if self._matches(doc, query or {}):
                return dict(doc)
        return None

    def find(self, query: Optional[Dict[str, Any]] = None):
        matched = [dict(d) for d in self.docs if self._matches(d, query or {})]
        return InMemoryCursor(matched)

    def update_one(self, query: Dict[str, Any], update: Dict[str, Any], upsert: bool = False):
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
                        else:
                            self.docs[i][k] = v
                return UpdateResult(matched_count=1, modified_count=1)
        if upsert:
            new_doc = {}
            for k, v in query.items():
                if not k.startswith("$"):
                    new_doc[k] = v
            if "$set" in update:
                new_doc.update(update["$set"])
            if "_id" not in new_doc:
                import uuid
                new_doc["_id"] = str(uuid.uuid4())
            self.docs.append(new_doc)
            return UpdateResult(matched_count=0, modified_count=1, upserted_id=new_doc["_id"])
        return UpdateResult(matched_count=0, modified_count=0)

    def delete_one(self, query: Dict[str, Any]):
        for i, doc in enumerate(self.docs):
            if self._matches(doc, query):
                del self.docs[i]
                return DeleteResult(1)
        return DeleteResult(0)

    def delete_many(self, query: Dict[str, Any]):
        before = len(self.docs)
        self.docs = [d for d in self.docs if not self._matches(d, query)]
        return DeleteResult(before - len(self.docs))

    def count_documents(self, query: Optional[Dict[str, Any]] = None) -> int:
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
        logger.info("Connected to MongoDB successfully.")
    except Exception as e:
        if settings.ALLOW_INMEMORY_DB_FALLBACK:
            logger.warning("MongoDB offline, activating ResilientInMemoryDB fallback: %s", e)
            db_connection.client = InMemoryClient()
            db_connection.db = ResilientInMemoryDB()
            db_connection.is_in_memory = True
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
