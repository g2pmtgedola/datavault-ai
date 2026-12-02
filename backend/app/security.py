import hashlib
import hmac
import os
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.config import (
    ACCESS_TOKEN_EXPIRE_MINUTES,
    ALLOWED_EXTENSIONS,
    ENTITY_HMAC_KEY,
    JWT_ALGORITHM,
    JWT_SECRET_KEY,
    MASTER_AES_KEY,
    MAX_UPLOAD_SIZE_BYTES,
)
from app.database import get_db
from app.models import AuditLog, Document, RevokedToken, SecurityAlert, User

ph = PasswordHasher(time_cost=2, memory_cost=65536, parallelism=2)
bearer_scheme = HTTPBearer(auto_error=False)


def hash_password(password: str) -> str:
    return ph.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return ph.verify(password_hash, password)
    except VerifyMismatchError:
        return False
    except Exception:
        return False


def hmac_entity(value: str) -> str:
    """Create a deterministic, non-reversible HMAC-SHA256 digest of a sensitive value."""
    return hmac.new(ENTITY_HMAC_KEY, value.strip().encode("utf-8"), hashlib.sha256).hexdigest()


def encrypt_bytes(plaintext: bytes) -> bytes:
    """Encrypt bytes using AES-256-GCM with a unique 12-byte random nonce."""
    aesgcm = AESGCM(MASTER_AES_KEY)
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)
    return nonce + ciphertext


def decrypt_bytes(blob: bytes) -> bytes:
    """Decrypt AES-256-GCM encrypted blob (12-byte nonce + ciphertext + tag)."""
    if len(blob) < 28:
        raise ValueError("Corrupted encrypted payload")
    nonce = blob[:12]
    ciphertext = blob[12:]
    aesgcm = AESGCM(MASTER_AES_KEY)
    return aesgcm.decrypt(nonce, ciphertext, None)


def create_access_token(user: User) -> tuple[str, str]:
    jti = uuid.uuid4().hex
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user.user_id),
        "org_id": user.organization_id,
        "role": user.role,
        "jti": jti,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)).timestamp()),
    }
    token = jwt.encode(payload, JWT_SECRET_KEY, algorithm=JWT_ALGORITHM)
    return token, jti


def decode_token(token: str) -> dict:
    try:
        return jwt.decode(token, JWT_SECRET_KEY, algorithms=[JWT_ALGORITHM])
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session expired. Please log in again.")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid authentication token.")


def get_client_ip(request: Optional[Request]) -> str:
    if request is None:
        return "127.0.0.1"
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()[:64]
    return (request.client.host if request.client else "127.0.0.1")[:64]


def record_audit(
    db: Session,
    action: str,
    user_id: Optional[int] = None,
    organization_id: Optional[int] = None,
    document_id: Optional[int] = None,
    severity: str = "INFO",
    ip_address: str = "127.0.0.1",
    details: str = "",
) -> None:
    log = AuditLog(
        organization_id=organization_id,
        user_id=user_id,
        document_id=document_id,
        action=action,
        severity=severity,
        ip_address=ip_address,
        details=details[:500],
    )
    db.add(log)
    db.commit()


def record_security_alert(
    db: Session,
    alert_type: str,
    description: str,
    organization_id: Optional[int] = None,
    user_id: Optional[int] = None,
    ip_address: str = "127.0.0.1",
) -> None:
    alert = SecurityAlert(
        organization_id=organization_id,
        user_id=user_id,
        alert_type=alert_type,
        description=description[:500],
        ip_address=ip_address,
    )
    db.add(alert)
    db.commit()


def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    if not credentials or not credentials.credentials:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required.")

    payload = decode_token(credentials.credentials)
    jti = payload.get("jti")
    if jti and db.query(RevokedToken).filter(RevokedToken.jti == jti).first():
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token has been revoked.")

    user_id = int(payload["sub"])
    user = db.query(User).filter(User.user_id == user_id).first()
    if not user or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User account inactive or not found.")
    return user


def require_admin(current_user: User = Depends(get_current_user)) -> User:
    if current_user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator privileges required.",
        )
    return current_user


def verify_document_access(
    document: Optional[Document],
    current_user: User,
    db: Session,
    ip_address: str = "127.0.0.1",
) -> Document:
    """
    Enforces strict multi-tenant organization isolation and RBAC.
    Blueprint Section 3 & 8.2: Backend must verify organization_id and ownership on every request.
    """
    if not document:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document not found.")

    if document.organization_id != current_user.organization_id:
        record_security_alert(
            db=db,
            alert_type="CROSS_TENANT_ACCESS_ATTEMPT",
            description=f"User {current_user.user_id} (org {current_user.organization_id}) attempted to access document {document.document_id} (org {document.organization_id}).",
            organization_id=current_user.organization_id,
            user_id=current_user.user_id,
            ip_address=ip_address,
        )
        record_audit(
            db=db,
            action="ACCESS_DENIED_CROSS_TENANT",
            user_id=current_user.user_id,
            organization_id=current_user.organization_id,
            document_id=document.document_id,
            severity="CRITICAL",
            ip_address=ip_address,
            details="Blocked unauthorized cross-organization document access.",
        )
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied: tenant isolation policy.")

    return document


def sanitize_filename(filename: str) -> str:
    """Prevent path traversal and strip unsafe characters."""
    base = Path(filename).name
    safe = "".join(c if c.isalnum() or c in "._- " else "_" for c in base).strip()
    return safe or f"document_{secrets.token_hex(4)}"


def validate_uploaded_file(filename: str, content: bytes) -> tuple[str, str]:
    """
    Validate file extension, size, and magic bytes to prevent executable uploads and extension spoofing.
    Returns (safe_filename, normalized_file_type).
    """
    safe_name = sanitize_filename(filename)
    ext = Path(safe_name).suffix.lower()

    if ext not in ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported or dangerous file type '{ext}'. Allowed: PDF, DOCX, JPG, PNG.",
        )

    if len(content) == 0:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Uploaded file is empty.")

    if len(content) > MAX_UPLOAD_SIZE_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"File exceeds maximum allowed size of {MAX_UPLOAD_SIZE_BYTES // (1024 * 1024)} MB.",
        )

    # Reject executable signatures regardless of extension (MZ = PE/EXE/DLL, \x7fELF = Linux ELF, #! = Script)
    if content.startswith(b"MZ") or content.startswith(b"\x7fELF") or content.startswith(b"#!"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Executable or script payload detected and blocked by security filter.",
        )

    # Magic-byte verification against claimed extension
    if ext == ".pdf":
        if not content.lstrip()[:5].startswith(b"%PDF-"):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="File extension spoofing detected: invalid PDF header.")
        return safe_name, "PDF"

    if ext in {".jpg", ".jpeg"}:
        if not content.startswith(b"\xff\xd8\xff"):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="File extension spoofing detected: invalid JPEG header.")
        return safe_name, "JPG"

    if ext == ".png":
        if not content.startswith(b"\x89PNG\r\n\x1a\n"):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="File extension spoofing detected: invalid PNG header.")
        return safe_name, "PNG"

    if ext == ".docx":
        if not content.startswith(b"PK\x03\x04"):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="File extension spoofing detected: invalid DOCX archive.")
        return safe_name, "DOCX"

    raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Unsupported file format.")
