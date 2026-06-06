from fastapi import Security, HTTPException, Depends, Request
from fastapi.security.api_key import APIKeyHeader
from sqlalchemy.orm import Session
from passlib.context import CryptContext
from database import get_db, ApiKey

api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

def get_current_api_key(request: Request, api_key: str = Security(api_key_header), db: Session = Depends(get_db)):
    if not api_key:
        raise HTTPException(status_code=401, detail="Missing X-API-Key header")
    
    keys = db.query(ApiKey).all()
    for key_record in keys:
        if pwd_context.verify(api_key, key_record.hashed_key):
            return key_record
            
    raise HTTPException(status_code=401, detail="Invalid API Key")

def require_scope(allowed_scopes: list):
    def dependency(key_record: ApiKey = Depends(get_current_api_key)):
        if key_record.scope not in allowed_scopes:
            raise HTTPException(status_code=403, detail="Insufficient scope for action")
        return key_record
    return dependency
