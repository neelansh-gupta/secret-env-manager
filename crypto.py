import os
import base64
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def get_master_key() -> bytes:
    key_b64 = os.environ.get("MASTER_ENCRYPTION_KEY")
    if not key_b64:
        raise ValueError("MASTER_ENCRYPTION_KEY not set")
    return base64.b64decode(key_b64)

def encrypt_secret(key: str, env: str, plaintext: str, master_key: bytes = None) -> dict:
    mk = master_key or get_master_key()
    aesgcm = AESGCM(mk)
    nonce = os.urandom(12)
    # AAD ensures ciphertext cannot be swapped across keys/environments
    aad = f"{key}||{env}".encode('utf-8')
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode('utf-8'), aad)
    
    # AESGCM automatically appends the 16-byte auth tag to the end
    actual_ciphertext = ciphertext[:-16]
    auth_tag = ciphertext[-16:]
    
    return {
        "ciphertext": base64.b64encode(actual_ciphertext).decode('utf-8'),
        "nonce": base64.b64encode(nonce).decode('utf-8'),
        "auth_tag": base64.b64encode(auth_tag).decode('utf-8')
    }

def decrypt_secret(key: str, env: str, ciphertext_b64: str, nonce_b64: str, auth_tag_b64: str, master_key: bytes = None) -> str:
    mk = master_key or get_master_key()
    aesgcm = AESGCM(mk)
    nonce = base64.b64decode(nonce_b64)
    ciphertext = base64.b64decode(ciphertext_b64)
    auth_tag = base64.b64decode(auth_tag_b64)
    aad = f"{key}||{env}".encode('utf-8')
    
    # Reassemble payload for cryptography library verification
    payload = ciphertext + auth_tag
    plaintext = aesgcm.decrypt(nonce, payload, aad)
    return plaintext.decode('utf-8')
