import base64
from fastapi import FastAPI, Depends, HTTPException, BackgroundTasks, Request
from sqlalchemy.orm import Session
from pydantic import BaseModel
import database, crypto, auth

app = FastAPI(title=".env Secrets Manager")

class SecretSchema(BaseModel):
    key: str
    value: str
    environment: database.EnvironmentEnum

class RotateKeyRequest(BaseModel):
    new_master_key: str

def log_audit(db: Session, secret_key: str, env: str, api_key_id: int, action: str, ip: str):
    log = database.AuditLog(secret_key=secret_key, environment=env, api_key_id=api_key_id, action=action, ip_address=ip)
    db.add(log)
    db.commit()

@app.post("/secrets", status_code=201)
def create_secret(
    secret: SecretSchema, request: Request, bg_tasks: BackgroundTasks,
    db: Session = Depends(database.get_db), api_key: database.ApiKey = Depends(auth.require_scope(["readwrite", "admin"]))
):
    try:
        enc_data = crypto.encrypt_secret(secret.key, secret.environment.value, secret.value)
    except Exception:
        raise HTTPException(status_code=500, detail="Encryption failure")

    db_secret = db.query(database.Secret).filter_by(key=secret.key, environment=secret.environment).first()
    if db_secret:
        db_secret.encrypted_value, db_secret.nonce, db_secret.auth_tag = enc_data["ciphertext"], enc_data["nonce"], enc_data["auth_tag"]
    else:
        db_secret = database.Secret(
            key=secret.key, 
            environment=secret.environment, 
            encrypted_value=enc_data["ciphertext"],
            nonce=enc_data["nonce"],
            auth_tag=enc_data["auth_tag"]
        )
        db.add(db_secret)
        
    db.commit()
    bg_tasks.add_task(log_audit, db, secret.key, secret.environment.value, api_key.id, "POST/PUT", request.client.host)
    return {"key": db_secret.key, "environment": db_secret.environment, "created_at": db_secret.created_at}

@app.get("/secrets/{key}")
def get_secret(
    key: str, environment: database.EnvironmentEnum, request: Request, bg_tasks: BackgroundTasks,
    db: Session = Depends(database.get_db), api_key: database.ApiKey = Depends(auth.require_scope(["readonly", "readwrite", "admin"]))
):
    db_secret = db.query(database.Secret).filter_by(key=key, environment=environment).first()
    if not db_secret:
        raise HTTPException(status_code=404, detail="Secret not found")
        
    try:
        plaintext = crypto.decrypt_secret(db_secret.key, db_secret.environment.value, db_secret.encrypted_value, db_secret.nonce, db_secret.auth_tag)
    except Exception:
        raise HTTPException(status_code=500, detail="Decryption failure / Auth tag mismatch")
        
    bg_tasks.add_task(log_audit, db, key, environment.value, api_key.id, "GET", request.client.host)
    return {"key": db_secret.key, "value": plaintext, "environment": db_secret.environment}

@app.put("/secrets/{key}")
def update_secret(key: str, secret: SecretSchema, request: Request, bg_tasks: BackgroundTasks, db: Session = Depends(database.get_db), api_key: database.ApiKey = Depends(auth.require_scope(["readwrite", "admin"]))):
    if key != secret.key:
        raise HTTPException(status_code=400, detail="Path key and body key must match")
    return create_secret(secret, request, bg_tasks, db, api_key)

@app.delete("/secrets/{key}", status_code=204)
def delete_secret(
    key: str, environment: database.EnvironmentEnum, request: Request, bg_tasks: BackgroundTasks,
    db: Session = Depends(database.get_db), api_key: database.ApiKey = Depends(auth.require_scope(["readwrite", "admin"]))
):
    db_secret = db.query(database.Secret).filter_by(key=key, environment=environment).first()
    if not db_secret:
        raise HTTPException(status_code=404, detail="Secret not found")
        
    db.delete(db_secret)
    db.commit()
    bg_tasks.add_task(log_audit, db, key, environment.value, api_key.id, "DELETE", request.client.host)

@app.get("/secrets")
def list_environment_secrets(
    environment: database.EnvironmentEnum, request: Request, bg_tasks: BackgroundTasks,
    db: Session = Depends(database.get_db), api_key: database.ApiKey = Depends(auth.require_scope(["readonly", "readwrite", "admin"]))
):
    """Endpoint needed for the fetch-secrets.sh script"""
    secrets = db.query(database.Secret).filter_by(environment=environment).all()
    results = []
    for s in secrets:
        try:
            val = crypto.decrypt_secret(s.key, s.environment.value, s.encrypted_value, s.nonce, s.auth_tag)
            results.append({"key": s.key, "value": val})
        except Exception:
            continue
    bg_tasks.add_task(log_audit, db, "BATCH_EXPORT", environment.value, api_key.id, "LIST", request.client.host)
    return results

@app.get("/admin/audit")
def get_audit_logs(db: Session = Depends(database.get_db), api_key: database.ApiKey = Depends(auth.require_scope(["admin"]))):
    return db.query(database.AuditLog).order_by(database.AuditLog.timestamp.desc()).all()

@app.post("/admin/rotate-master-key")
def rotate_master_key(req: RotateKeyRequest, db: Session = Depends(database.get_db), api_key: database.ApiKey = Depends(auth.require_scope(["admin"]))):
    try:
        new_mk = base64.b64decode(req.new_master_key)
        if len(new_mk) != 32:
            raise ValueError()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid new master key format (must be 32 bytes base64)")

    for s in db.query(database.Secret).all():
        try:
            plaintext = crypto.decrypt_secret(s.key, s.environment.value, s.encrypted_value, s.nonce, s.auth_tag)
            enc_data = crypto.encrypt_secret(s.key, s.environment.value, plaintext, master_key=new_mk)
            s.encrypted_value, s.nonce, s.auth_tag = enc_data["ciphertext"], enc_data["nonce"], enc_data["auth_tag"]
        except Exception:
            raise HTTPException(status_code=500, detail="Internal error during rotation")
    db.commit()
    return {"message": "Key rotation complete."}
