import hashlib
import secrets
from datetime import datetime, timedelta, timezone
from typing import Optional

import fitz
import jwt
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.config import JWT_ALGORITHM, JWT_SECRET_KEY
from app.database import get_db
from app.models import (
    Document,
    MaskedDocument,
    ScanResult,
    SecureSharingLink,
    SharingAccessLog,
    User,
)
from app.security import (
    decrypt_bytes,
    get_client_ip,
    get_current_user,
    hash_password,
    record_audit,
    record_security_alert,
    verify_document_access,
    verify_password,
)

router = APIRouter(tags=["Secure Document Sharing"])


def _hash_share_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _compute_share_status(link: SecureSharingLink) -> str:
    if link.is_revoked:
        return "Revoked"
    now = datetime.now(timezone.utc)
    exp = link.expires_at.replace(tzinfo=timezone.utc) if link.expires_at.tzinfo is None else link.expires_at
    if now > exp:
        return "Expired"
    if link.access_count >= link.max_accesses:
        return "Access Limit Reached"
    return "Active"


def _log_share_event(db: Session, share_id: int, event_type: str, ip: str) -> None:
    db.add(SharingAccessLog(share_id=share_id, event_type=event_type, ip_address=ip))
    db.commit()


def _create_share_ticket(share_id: int) -> str:
    now = datetime.now(timezone.utc)
    return jwt.encode(
        {
            "share_id": share_id,
            "scope": "public_share_ticket",
            "exp": int((now + timedelta(minutes=30)).timestamp()),
        },
        JWT_SECRET_KEY,
        algorithm=JWT_ALGORITHM,
    )


def _verify_share_ticket(ticket: Optional[str], share_id: int) -> bool:
    if not ticket:
        return False
    try:
        payload = jwt.decode(ticket, JWT_SECRET_KEY, algorithms=[JWT_ALGORITHM])
        return payload.get("scope") == "public_share_ticket" and int(payload.get("share_id", -1)) == share_id
    except Exception:
        return False


class CreateShareRequest(BaseModel):
    document_id: int
    use_masked: bool = True
    password: Optional[str] = Field(None, max_length=128)
    expiry_preset: str = Field("24h")  # 1h | 24h | 7d | 30d | custom
    custom_expires_at: Optional[str] = None
    max_accesses: int = Field(10, ge=1, le=500)
    allow_download: bool = True
    allow_preview: bool = True


class UpdateShareRequest(BaseModel):
    max_accesses: Optional[int] = Field(None, ge=1, le=500)
    allow_download: Optional[bool] = None
    allow_preview: Optional[bool] = None


class VerifySharePasswordRequest(BaseModel):
    password: str = ""


@router.get("/api/sharing/preflight/{document_id}")
def sharing_preflight(
    document_id: int,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Check risk level and masking status before creating a sharing link."""
    doc = db.query(Document).filter(Document.document_id == document_id).first()
    doc = verify_document_access(doc, current_user, db, get_client_ip(request))
    latest_scan = (
        db.query(ScanResult)
        .filter(ScanResult.document_id == doc.document_id)
        .order_by(ScanResult.scanned_at.desc())
        .first()
    )
    latest_masked = (
        db.query(MaskedDocument)
        .filter(MaskedDocument.document_id == doc.document_id)
        .order_by(MaskedDocument.created_at.desc())
        .first()
    )
    is_masked = bool(latest_masked and latest_masked.verification_passed)
    risk_level = latest_scan.risk_level if latest_scan else "Unknown"
    warning = None
    if not is_masked and (not latest_scan or latest_scan.total_detected > 0):
        warning = (
            f"Warning: '{doc.file_name}' has NOT been masked (Risk: {risk_level}). "
            "Sharing the unprotected original may expose sensitive information. Masking is strongly recommended."
        )
    return {
        "document_id": doc.document_id,
        "file_name": doc.file_name,
        "risk_level": risk_level,
        "risk_score": latest_scan.risk_score if latest_scan else 0,
        "is_masked": is_masked,
        "latest_masked_id": latest_masked.masked_id if latest_masked else None,
        "warning": warning,
    }


@router.post("/api/sharing/create", status_code=status.HTTP_201_CREATED)
def create_sharing_link(
    req: CreateShareRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    ip = get_client_ip(request)
    doc = db.query(Document).filter(Document.document_id == req.document_id).first()
    doc = verify_document_access(doc, current_user, db, ip)

    masked_id = None
    if req.use_masked:
        latest_masked = (
            db.query(MaskedDocument)
            .filter(MaskedDocument.document_id == doc.document_id)
            .order_by(MaskedDocument.created_at.desc())
            .first()
        )
        if latest_masked:
            masked_id = latest_masked.masked_id

    now = datetime.now(timezone.utc)
    if req.expiry_preset == "1h":
        expires_at = now + timedelta(hours=1)
    elif req.expiry_preset == "7d":
        expires_at = now + timedelta(days=7)
    elif req.expiry_preset == "30d":
        expires_at = now + timedelta(days=30)
    elif req.expiry_preset == "custom" and req.custom_expires_at:
        try:
            expires_at = datetime.fromisoformat(req.custom_expires_at.replace("Z", "+00:00"))
            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=timezone.utc)
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid custom expiration date.")
    else:
        expires_at = now + timedelta(hours=24)

    raw_token = secrets.token_urlsafe(32)
    pw_hash = hash_password(req.password) if (req.password and req.password.strip()) else None

    link = SecureSharingLink(
        organization_id=current_user.organization_id,
        document_id=doc.document_id,
        masked_id=masked_id,
        created_by=current_user.user_id,
        token_hash=_hash_share_token(raw_token),
        password_hash=pw_hash,
        expires_at=expires_at,
        max_accesses=req.max_accesses,
        allow_download=req.allow_download,
        allow_preview=req.allow_preview,
    )
    db.add(link)
    db.commit()
    db.refresh(link)

    _log_share_event(db, link.share_id, "CREATED", ip)
    record_audit(
        db=db,
        action="SHARE_LINK_CREATED",
        user_id=current_user.user_id,
        organization_id=current_user.organization_id,
        document_id=doc.document_id,
        ip_address=ip,
        details=f"Created share #{link.share_id} (masked={masked_id is not None}, password={pw_hash is not None}, max={req.max_accesses})",
    )

    return {
        "share_id": link.share_id,
        "share_token": raw_token,  # Shown ONLY once on creation
        "status": _compute_share_status(link),
        "expires_at": link.expires_at.isoformat(),
        "is_masked_version": masked_id is not None,
        "password_protected": pw_hash is not None,
    }


@router.get("/api/sharing/links")
def list_sharing_links(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    links = (
        db.query(SecureSharingLink)
        .filter(SecureSharingLink.organization_id == current_user.organization_id)
        .order_by(SecureSharingLink.created_at.desc())
        .all()
    )
    docs = {d.document_id: d for d in db.query(Document).filter(Document.organization_id == current_user.organization_id).all()}

    out = []
    for l in links:
        doc = docs.get(l.document_id)
        logs = (
            db.query(SharingAccessLog)
            .filter(SharingAccessLog.share_id == l.share_id)
            .order_by(SharingAccessLog.created_at.desc())
            .limit(15)
            .all()
        )
        out.append(
            {
                "share_id": l.share_id,
                "document_id": l.document_id,
                "file_name": doc.file_name if doc else "Document",
                "is_masked_version": l.masked_id is not None,
                "password_protected": l.password_hash is not None,
                "status": _compute_share_status(l),
                "expires_at": l.expires_at.isoformat(),
                "max_accesses": l.max_accesses,
                "access_count": l.access_count,
                "failed_attempts": l.failed_attempts,
                "allow_download": l.allow_download,
                "allow_preview": l.allow_preview,
                "created_at": l.created_at.isoformat(),
                "logs": [
                    {
                        "event_type": lg.event_type,
                        "ip_address": lg.ip_address,
                        "created_at": lg.created_at.isoformat(),
                    }
                    for lg in logs
                ],
            }
        )
    return {"links": out}


@router.patch("/api/sharing/links/{share_id}/revoke")
def revoke_sharing_link(
    share_id: int,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    ip = get_client_ip(request)
    link = (
        db.query(SecureSharingLink)
        .filter(
            SecureSharingLink.share_id == share_id,
            SecureSharingLink.organization_id == current_user.organization_id,
        )
        .first()
    )
    if not link:
        raise HTTPException(status_code=404, detail="Sharing link not found.")
    link.is_revoked = True
    db.commit()
    _log_share_event(db, link.share_id, "REVOKED", ip)
    record_audit(
        db=db,
        action="SHARE_LINK_REVOKED",
        user_id=current_user.user_id,
        organization_id=current_user.organization_id,
        document_id=link.document_id,
        ip_address=ip,
        details=f"Revoked sharing link #{share_id}",
    )
    return {"share_id": share_id, "status": "Revoked"}


@router.patch("/api/sharing/links/{share_id}")
def update_sharing_link(
    share_id: int,
    req: UpdateShareRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    link = (
        db.query(SecureSharingLink)
        .filter(
            SecureSharingLink.share_id == share_id,
            SecureSharingLink.organization_id == current_user.organization_id,
        )
        .first()
    )
    if not link:
        raise HTTPException(status_code=404, detail="Sharing link not found.")
    if req.max_accesses is not None:
        link.max_accesses = req.max_accesses
    if req.allow_download is not None:
        link.allow_download = req.allow_download
    if req.allow_preview is not None:
        link.allow_preview = req.allow_preview
    db.commit()
    return {"share_id": link.share_id, "status": _compute_share_status(link)}


# -------------------- Public External Access Endpoints --------------------

def _get_valid_public_link(raw_token: str, db: Session, ip: str, skip_access_limit: bool = False) -> SecureSharingLink:
    th = _hash_share_token(raw_token)
    link = db.query(SecureSharingLink).filter(SecureSharingLink.token_hash == th).first()
    if not link:
        raise HTTPException(status_code=404, detail="Invalid or unknown sharing link.")

    if link.is_revoked:
        _log_share_event(db, link.share_id, "REVOKED_ATTEMPT", ip)
        raise HTTPException(status_code=403, detail="This sharing link has been revoked by the owner.")
    now = datetime.now(timezone.utc)
    exp = link.expires_at.replace(tzinfo=timezone.utc) if link.expires_at.tzinfo is None else link.expires_at
    if now > exp:
        _log_share_event(db, link.share_id, "EXPIRED_ATTEMPT", ip)
        raise HTTPException(status_code=410, detail="This sharing link has expired.")
    if not skip_access_limit and link.access_count >= link.max_accesses:
        _log_share_event(db, link.share_id, "LIMIT_REACHED", ip)
        raise HTTPException(status_code=403, detail="Maximum access limit reached for this link.")
    if link.failed_attempts >= 5:
        raise HTTPException(status_code=429, detail="Link temporarily locked due to repeated invalid password attempts.")
    return link


@router.get("/api/public/share/{raw_token}/meta")
def public_share_meta(raw_token: str, request: Request, db: Session = Depends(get_db)):
    ip = get_client_ip(request)
    link = _get_valid_public_link(raw_token, db, ip)
    doc = db.query(Document).filter(Document.document_id == link.document_id).first()
    return {
        "file_name": doc.file_name if doc else "Shared Document",
        "file_type": "PDF" if link.masked_id else (doc.file_type if doc else "PDF"),
        "is_protected_version": link.masked_id is not None,
        "password_required": link.password_hash is not None,
        "allow_download": link.allow_download,
        "allow_preview": link.allow_preview,
        "expires_at": link.expires_at.isoformat(),
        "remaining_accesses": max(0, link.max_accesses - link.access_count),
    }


@router.post("/api/public/share/{raw_token}/verify")
def public_share_verify(
    raw_token: str,
    req: VerifySharePasswordRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    ip = get_client_ip(request)
    link = _get_valid_public_link(raw_token, db, ip)

    if link.password_hash is not None:
        if not verify_password(req.password, link.password_hash):
            link.failed_attempts += 1
            db.commit()
            _log_share_event(db, link.share_id, "PASSWORD_FAILED", ip)
            if link.failed_attempts >= 5:
                record_security_alert(
                    db=db,
                    alert_type="SHARE_LINK_BRUTE_FORCE",
                    description=f"Sharing link #{link.share_id} locked after 5 failed password attempts.",
                    organization_id=link.organization_id,
                    ip_address=ip,
                )
            raise HTTPException(status_code=401, detail="Incorrect sharing password.")
        _log_share_event(db, link.share_id, "PASSWORD_OK", ip)

    link.access_count += 1
    db.commit()
    _log_share_event(db, link.share_id, "ACCESSED", ip)
    return {"ticket": _create_share_ticket(link.share_id), "authorized": True}


def _resolve_public_bytes(link: SecureSharingLink, db: Session) -> tuple[bytes, str, str]:
    doc = db.query(Document).filter(Document.document_id == link.document_id).first()
    if not doc:
        raise HTTPException(status_code=404, detail="Shared document no longer exists.")
    if link.masked_id:
        masked = db.query(MaskedDocument).filter(MaskedDocument.masked_id == link.masked_id).first()
        if not masked:
            raise HTTPException(status_code=404, detail="Masked version no longer exists.")
        base = doc.file_name.rsplit(".", 1)[0]
        return decrypt_bytes(open(masked.output_path, "rb").read()), "PDF", f"{base}_MASKED.pdf"
    return decrypt_bytes(open(doc.file_path, "rb").read()), doc.file_type, doc.file_name


@router.get("/api/public/share/{raw_token}/preview")
def public_share_preview(
    raw_token: str,
    request: Request,
    ticket: Optional[str] = Query(None),
    db: Session = Depends(get_db),
):
    ip = get_client_ip(request)
    link = _get_valid_public_link(raw_token, db, ip, skip_access_limit=True)
    if not link.allow_preview:
        raise HTTPException(status_code=403, detail="Preview is disabled for this sharing link.")
    if not _verify_share_ticket(ticket, link.share_id):
        raise HTTPException(status_code=401, detail="Session verification required.")

    raw_bytes, ft, _ = _resolve_public_bytes(link, db)
    if ft.upper() == "PDF":
        pdf = fitz.open(stream=raw_bytes, filetype="pdf")
        try:
            pix = pdf[0].get_pixmap(dpi=130)
            return Response(content=pix.tobytes("png"), media_type="image/png")
        finally:
            pdf.close()
    return Response(content=raw_bytes, media_type="image/png" if ft.upper() == "PNG" else "image/jpeg")


@router.get("/api/public/share/{raw_token}/download")
def public_share_download(
    raw_token: str,
    request: Request,
    ticket: Optional[str] = Query(None),
    db: Session = Depends(get_db),
):
    ip = get_client_ip(request)
    link = _get_valid_public_link(raw_token, db, ip, skip_access_limit=True)
    if not link.allow_download:
        raise HTTPException(status_code=403, detail="Downloading is disabled for this sharing link.")
    if not _verify_share_ticket(ticket, link.share_id):
        raise HTTPException(status_code=401, detail="Session verification required.")

    raw_bytes, ft, dl_name = _resolve_public_bytes(link, db)
    _log_share_event(db, link.share_id, "DOWNLOADED", ip)
    media = "application/pdf" if ft.upper() == "PDF" else "application/octet-stream"
    return Response(
        content=raw_bytes,
        media_type=media,
        headers={"Content-Disposition": f'attachment; filename="{dl_name}"'},
    )
