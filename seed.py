import os
from database import SessionLocal, ApiKey, Base, engine
from passlib.context import CryptContext

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

def seed_db():
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    if db.query(ApiKey).first():
        return  # Already seeded

    keys = [
        {"name": "readonly", "key": os.environ.get("SEED_READONLY_KEY", "dev-readonly"), "scope": "readonly"},
        {"name": "readwrite", "key": os.environ.get("SEED_READWRITE_KEY", "dev-readwrite"), "scope": "readwrite"},
        {"name": "admin", "key": os.environ.get("SEED_ADMIN_KEY", "dev-admin"), "scope": "admin"},
    ]

    for k in keys:
        hashed = pwd_context.hash(k["key"])
        db.add(ApiKey(name=k["name"], hashed_key=hashed, scope=k["scope"]))
        
    db.commit()
    db.close()

if __name__ == "__main__":
    seed_db()
