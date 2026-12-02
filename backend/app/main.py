import hashlib
import io
import json
import os
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import List, Optional

import fitz
from fastapi import Depends, FastAPI, File, HTTPException, Query, Request, UploadFile, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, Response
from fastapi.security import HTTPAuthorizationCredentials
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.ai_engine import DetectedEntity, scan_pages_for_sensitive_data
from app.config import LOCKOUT_MINUTES, MASKED_DIR, MAX_FAILED_LOGINS, ORIGINALS_DIR
from app.database import Base, SessionLocal, engine, get_db
from app.masking_engine import create_masked_pdf
from app.migrations import run_schema_migrations
from app.models import (
    AuditLog,
    DetectedData,
    Document,
    DocumentVersion,
    MaskedDocument,
    Organization,
    RevokedToken,
    ScanAttribute,
    ScanResult,
    SecureSharingLink,
    SecurityAlert,
    User,
)
from app.ocr_engine import extract_document_text
from app.report_engine import generate_privacy_report_pdf
from app.routers import (
    bulk_scanner,
    doc_management,
    privacy_assistant,
    risk_advisor,
    secure_sharing,
    version_compare,
)
from app.security import (
    bearer_scheme,
    create_access_token,
    decode_token,
    decrypt_bytes,
    encrypt_bytes,
    get_client_ip,
    get_current_user,
    hash_password,
    hmac_entity,
    record_audit,
    record_security_alert,
    require_admin,
    validate_uploaded_file,
    verify_document_access,
    verify_password,
)
from app.seed import seed_initial_data

Base.metadata.create_all(bind=engine)
run_schema_migrations(engine)

app = FastAPI(
    title="DATAVAULT AI — Intelligent Privacy Scanner API",
    description="AI-powered sensitive information detection, risk assessment, and permanent document masking for SMEs.",
    version="2.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(doc_management.router)
app.include_router(risk_advisor.router)
app.include_router(secure_sharing.router)
app.include_router(bulk_scanner.router)
app.include_router(version_compare.router)
app.include_router(privacy_assistant.router)


@app.on_event("startup")
def on_startup():
    db = SessionLocal()
    try:
        seed_initial_data(db)
    finally:
        db.close()


# -------------------- Pydantic Schemas --------------------

class RegisterRequest(BaseModel):
    organization_name: str = Field(..., min_length=2, max_length=200)
    full_name: str = Field(..., min_length=2, max_length=150)
    email: str = Field(..., min_length=5, max_length=200)
    password: str = Field(..., min_length=8, max_length=128)


class LoginRequest(BaseModel):
    email: str
    password: str


class MaskRequest(BaseModel):
    detection_ids: Optional[List[int]] = None
    flatten: bool = True


class ScanAttributeCreate(BaseModel):
    attribute_name: str = Field(..., min_length=2, max_length=120)
    data_category: str = Field("Custom Attribute", min_length=2, max_length=80)
    pattern_type: str = Field("regex", pattern="^(regex|keyword)$")
    pattern_value: str = Field(..., min_length=2, max_length=300)
    sensitivity_level: str = Field("High", pattern="^(Low|Medium|High|Critical)$")


def _get_active_custom_attributes(db: Session) -> list[dict]:
    rows = db.query(ScanAttribute).filter(ScanAttribute.is_active == True).all()
    return [
        {
            "attribute_name": r.attribute_name,
            "data_category": r.data_category,
            "pattern_type": r.pattern_type,
            "pattern_value": r.pattern_value,
            "sensitivity_level": r.sensitivity_level,
            "is_active": r.is_active,
        }
        for r in rows
    ]


# -------------------- Health --------------------

@app.get("/api/health")
def health_check():
    return {
        "status": "healthy",
        "service": "DATAVAULT AI",
        "security": {
            "encryption_at_rest": "AES-256-GCM",
            "password_hashing": "Argon2id",
            "auth": "JWT + JTI Revocation",
            "tenant_isolation": "Strict Organization Scoping",
        },
    }


# -------------------- Auth Endpoints --------------------

@app.post("/api/auth/register", status_code=status.HTTP_201_CREATED)
def register(req: RegisterRequest, request: Request, db: Session = Depends(get_db)):
    ip = get_client_ip(request)
    email_norm = req.email.strip().lower()
    if db.query(User).filter(User.email == email_norm).first():
        raise HTTPException(status_code=400, detail="Email is already registered.")

    org = db.query(Organization).filter(Organization.business_email == email_norm).first()
    if not org:
        org = Organization(organization_name=req.organization_name.strip(), business_email=email_norm)
        db.add(org)
        db.flush()

    user = User(
        organization_id=org.organization_id,
        full_name=req.full_name.strip(),
        email=email_norm,
        password_hash=hash_password(req.password),
        role="business_user",
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    record_audit(
        db=db,
        action="USER_REGISTERED",
        user_id=user.user_id,
        organization_id=org.organization_id,
        ip_address=ip,
        details=f"Registered business_user in {org.organization_name}",
    )
    token, _ = create_access_token(user)
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": {
            "user_id": user.user_id,
            "full_name": user.full_name,
            "email": user.email,
            "role": user.role,
            "organization_id": org.organization_id,
            "organization_name": org.organization_name,
        },
    }


@app.post("/api/auth/login")
def login(req: LoginRequest, request: Request, db: Session = Depends(get_db)):
    ip = get_client_ip(request)
    email_norm = req.email.strip().lower()
    user = db.query(User).filter(User.email == email_norm).first()

    if not user:
        record_audit(db=db, action="LOGIN_FAILED", severity="WARNING", ip_address=ip, details=f"Unknown email: {email_norm}")
        raise HTTPException(status_code=401, detail="Invalid email or password.")

    if not user.is_active:
        raise HTTPException(status_code=403, detail="Account is deactivated. Contact your administrator.")

    now = datetime.now(timezone.utc)
    if user.locked_until and user.locked_until.replace(tzinfo=timezone.utc) > now:
        raise HTTPException(status_code=429, detail="Account temporarily locked due to multiple failed login attempts.")

    if not verify_password(req.password, user.password_hash):
        user.failed_login_attempts += 1
        if user.failed_login_attempts >= MAX_FAILED_LOGINS:
            user.locked_until = now + timedelta(minutes=LOCKOUT_MINUTES)
            record_security_alert(
                db=db,
                alert_type="BRUTE_FORCE_LOCKOUT",
                description=f"Account {user.email} locked for {LOCKOUT_MINUTES}m after {MAX_FAILED_LOGINS} failed logins.",
                organization_id=user.organization_id,
                user_id=user.user_id,
                ip_address=ip,
            )
        db.commit()
        record_audit(
            db=db,
            action="LOGIN_FAILED",
            user_id=user.user_id,
            organization_id=user.organization_id,
            severity="WARNING",
            ip_address=ip,
            details="Invalid password attempt",
        )
        raise HTTPException(status_code=401, detail="Invalid email or password.")

    user.failed_login_attempts = 0
    user.locked_until = None
    db.commit()

    org = db.query(Organization).filter(Organization.organization_id == user.organization_id).first()
    token, _ = create_access_token(user)
    record_audit(
        db=db,
        action="USER_LOGIN",
        user_id=user.user_id,
        organization_id=user.organization_id,
        ip_address=ip,
        details=f"Authenticated as {user.role}",
    )

    return {
        "access_token": token,
        "token_type": "bearer",
        "user": {
            "user_id": user.user_id,
            "full_name": user.full_name,
            "email": user.email,
            "role": user.role,
            "organization_id": user.organization_id,
            "organization_name": org.organization_name if org else "SME Organization",
        },
    }


@app.post("/api/auth/logout")
def logout(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if credentials and credentials.credentials:
        payload = decode_token(credentials.credentials)
        jti = payload.get("jti")
        if jti and not db.query(RevokedToken).filter(RevokedToken.jti == jti).first():
            db.add(RevokedToken(jti=jti))
            db.commit()
    record_audit(
        db=db,
        action="USER_LOGOUT",
        user_id=current_user.user_id,
        organization_id=current_user.organization_id,
        ip_address=get_client_ip(request),
        details="Session token revoked",
    )
    return {"message": "Logged out and session token revoked."}


@app.get("/api/auth/me")
def get_me(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    org = db.query(Organization).filter(Organization.organization_id == current_user.organization_id).first()
    return {
        "user_id": current_user.user_id,
        "full_name": current_user.full_name,
        "email": current_user.email,
        "role": current_user.role,
        "organization_id": current_user.organization_id,
        "organization_name": org.organization_name if org else "",
    }


# -------------------- Document Endpoints --------------------

@app.post("/api/documents/upload", status_code=status.HTTP_201_CREATED)
async def upload_document(
    request: Request,
    file: UploadFile = File(...),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    ip = get_client_ip(request)
    raw_bytes = await file.read()

    try:
        safe_name, file_type = validate_uploaded_file(file.filename or "upload.bin", raw_bytes)
    except HTTPException as exc:
        record_security_alert(
            db=db,
            alert_type="MALICIOUS_OR_INVALID_UPLOAD",
            description=f"Blocked upload '{file.filename}': {exc.detail}",
            organization_id=current_user.organization_id,
            user_id=current_user.user_id,
            ip_address=ip,
        )
        raise

    sha256_hex = hashlib.sha256(raw_bytes).hexdigest()
    encrypted_blob = encrypt_bytes(raw_bytes)
    storage_name = f"{uuid.uuid4().hex}.enc"
    enc_path = ORIGINALS_DIR / storage_name
    enc_path.write_bytes(encrypted_blob)

    doc = Document(
        organization_id=current_user.organization_id,
        user_id=current_user.user_id,
        file_name=safe_name,
        file_type=file_type,
        file_size=len(raw_bytes),
        file_sha256=sha256_hex,
        file_path=str(enc_path),
        status="Uploaded",
    )
    db.add(doc)
    db.flush()

    db.add(
        DocumentVersion(
            document_id=doc.document_id,
            version_number=1,
            version_type="Original",
            file_name=doc.file_name,
            file_path=doc.file_path,
            file_sha256=doc.file_sha256,
            uploaded_by=current_user.user_id,
        )
    )
    db.commit()
    db.refresh(doc)

    record_audit(
        db=db,
        action="UPLOAD_DOCUMENT",
        user_id=current_user.user_id,
        organization_id=current_user.organization_id,
        document_id=doc.document_id,
        ip_address=ip,
        details=f"Encrypted with AES-256-GCM ({file_type}, {len(raw_bytes)} bytes)",
    )

    return {
        "document_id": doc.document_id,
        "file_name": doc.file_name,
        "file_type": doc.file_type,
        "file_size": doc.file_size,
        "status": doc.status,
        "uploaded_at": doc.uploaded_at.isoformat(),
        "encryption": "AES-256-GCM",
    }


@app.get("/api/documents")
def list_documents(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    docs = (
        db.query(Document)
        .filter(Document.organization_id == current_user.organization_id)
        .order_by(Document.uploaded_at.desc())
        .all()
    )
    result = []
    for d in docs:
        latest_scan = (
            db.query(ScanResult)
            .filter(ScanResult.document_id == d.document_id)
            .order_by(ScanResult.scanned_at.desc())
            .first()
        )
        latest_masked = (
            db.query(MaskedDocument)
            .filter(MaskedDocument.document_id == d.document_id)
            .order_by(MaskedDocument.created_at.desc())
            .first()
        )
        result.append(
            {
                "document_id": d.document_id,
                "file_name": d.file_name,
                "file_type": d.file_type,
                "file_size": d.file_size,
                "status": d.status,
                "uploaded_at": d.uploaded_at.isoformat(),
                "latest_scan_id": latest_scan.scan_id if latest_scan else None,
                "risk_score": latest_scan.risk_score if latest_scan else None,
                "risk_level": latest_scan.risk_level if latest_scan else None,
                "total_detected": latest_scan.total_detected if latest_scan else 0,
                "latest_masked_id": latest_masked.masked_id if latest_masked else None,
                "verification_passed": latest_masked.verification_passed if latest_masked else None,
            }
        )
    return {"documents": result}


@app.get("/api/documents/{document_id}/preview")
def preview_document_page(
    document_id: int,
    request: Request,
    page: int = Query(1, ge=1),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    doc = db.query(Document).filter(Document.document_id == document_id).first()
    doc = verify_document_access(doc, current_user, db, get_client_ip(request))

    raw_bytes = decrypt_bytes(open(doc.file_path, "rb").read())
    ft = doc.file_type.upper()

    if ft == "PDF":
        pdf = fitz.open(stream=raw_bytes, filetype="pdf")
        try:
            idx = min(page - 1, len(pdf) - 1)
            pix = pdf[idx].get_pixmap(dpi=130)
            return Response(content=pix.tobytes("png"), media_type="image/png")
        finally:
            pdf.close()

    if ft in {"JPG", "JPEG", "PNG"}:
        media = "image/jpeg" if ft in {"JPG", "JPEG"} else "image/png"
        return Response(content=raw_bytes, media_type=media)

    # For DOCX, return extracted text preview as JSON
    pages, _ = extract_document_text(raw_bytes, ft)
    return {"text_preview": pages[0].text if pages else ""}


# -------------------- AI Scan Endpoints --------------------

@app.post("/api/documents/{document_id}/scan")
def scan_document(
    document_id: int,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    ip = get_client_ip(request)
    doc = db.query(Document).filter(Document.document_id == document_id).first()
    doc = verify_document_access(doc, current_user, db, ip)

    # Decrypt original file in memory only
    raw_bytes = decrypt_bytes(open(doc.file_path, "rb").read())

    # Step 2: OCR / Text Extraction
    pages, engine_used = extract_document_text(raw_bytes, doc.file_type)

    # Step 3 & 4: AI Detection + Risk Assessment (including Admin custom attributes)
    custom_attrs = _get_active_custom_attributes(db)
    detections, risk_report = scan_pages_for_sensitive_data(pages, custom_attributes=custom_attrs)

    summary = (
        f"Scanned {len(pages)} page(s) using {engine_used}. "
        f"Detected {risk_report['total_detected']} sensitive item(s) across "
        f"{len(risk_report['category_breakdown'])} categories. "
        f"Risk Score: {risk_report['risk_score']}/100 ({risk_report['risk_level']})."
    )

    scan = ScanResult(
        document_id=doc.document_id,
        risk_score=risk_report["risk_score"],
        risk_level=risk_report["risk_level"],
        total_detected=risk_report["total_detected"],
        category_breakdown=json.dumps(risk_report["category_breakdown"]),
        ocr_engine_used=engine_used,
        ai_summary=summary,
    )
    db.add(scan)
    db.flush()

    # Store ONLY masked_value + HMAC hash (never plaintext!)
    for d in detections:
        db.add(
            DetectedData(
                scan_id=scan.scan_id,
                data_category=d.data_category,
                entity_type=d.entity_type,
                masked_value=d.masked_value,
                entity_hash=d.entity_hash,
                confidence=d.confidence,
                sensitivity_level=d.sensitivity_level,
                page_number=d.page_number,
                bbox_json=json.dumps(d.bbox),
                detection_method=d.detection_method,
                is_selected_for_mask=True,
            )
        )

    doc.status = "Scanned"
    db.commit()
    db.refresh(scan)

    record_audit(
        db=db,
        action="SCAN_DOCUMENT",
        user_id=current_user.user_id,
        organization_id=current_user.organization_id,
        document_id=doc.document_id,
        ip_address=ip,
        details=f"Scan #{scan.scan_id}: Risk {scan.risk_score}/100 ({scan.risk_level}), {scan.total_detected} detections",
    )

    return _serialize_scan(scan, doc, db)


@app.get("/api/scans/{scan_id}")
def get_scan_result(
    scan_id: int,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    scan = db.query(ScanResult).filter(ScanResult.scan_id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan result not found.")
    doc = db.query(Document).filter(Document.document_id == scan.document_id).first()
    doc = verify_document_access(doc, current_user, db, get_client_ip(request))
    return _serialize_scan(scan, doc, db)


@app.get("/api/scans/{scan_id}/detections")
def get_scan_detections(
    scan_id: int,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    scan = db.query(ScanResult).filter(ScanResult.scan_id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan result not found.")
    doc = db.query(Document).filter(Document.document_id == scan.document_id).first()
    verify_document_access(doc, current_user, db, get_client_ip(request))

    items = db.query(DetectedData).filter(DetectedData.scan_id == scan_id).all()
    return {
        "scan_id": scan_id,
        "detections": [
            {
                "detection_id": i.detection_id,
                "data_category": i.data_category,
                "entity_type": i.entity_type,
                "masked_value": i.masked_value,
                "confidence": i.confidence,
                "sensitivity_level": i.sensitivity_level,
                "page_number": i.page_number,
                "detection_method": i.detection_method,
                "is_selected_for_mask": i.is_selected_for_mask,
            }
            for i in items
        ],
    }


def _serialize_scan(scan: ScanResult, doc: Document, db: Session) -> dict:
    items = db.query(DetectedData).filter(DetectedData.scan_id == scan.scan_id).all()
    latest_masked = (
        db.query(MaskedDocument)
        .filter(MaskedDocument.scan_id == scan.scan_id)
        .order_by(MaskedDocument.created_at.desc())
        .first()
    )
    return {
        "scan_id": scan.scan_id,
        "document_id": doc.document_id,
        "file_name": doc.file_name,
        "file_type": doc.file_type,
        "risk_score": scan.risk_score,
        "risk_level": scan.risk_level,
        "total_detected": scan.total_detected,
        "category_breakdown": json.loads(scan.category_breakdown or "{}"),
        "ocr_engine_used": scan.ocr_engine_used,
        "ai_summary": scan.ai_summary,
        "scanned_at": scan.scanned_at.isoformat(),
        "detections": [
            {
                "detection_id": i.detection_id,
                "data_category": i.data_category,
                "entity_type": i.entity_type,
                "masked_value": i.masked_value,
                "confidence": i.confidence,
                "sensitivity_level": i.sensitivity_level,
                "page_number": i.page_number,
                "detection_method": i.detection_method,
                "is_selected_for_mask": i.is_selected_for_mask,
            }
            for i in items
        ],
        "masked_output": (
            {
                "masked_id": latest_masked.masked_id,
                "masked_count": latest_masked.masked_count,
                "verification_passed": latest_masked.verification_passed,
                "verification_details": json.loads(latest_masked.verification_details or "{}"),
                "created_at": latest_masked.created_at.isoformat(),
            }
            if latest_masked
            else None
        ),
    }


# -------------------- Masking & Download Endpoints --------------------

@app.post("/api/scans/{scan_id}/mask")
def mask_document(
    scan_id: int,
    req: MaskRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    ip = get_client_ip(request)
    scan = db.query(ScanResult).filter(ScanResult.scan_id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan result not found.")

    doc = db.query(Document).filter(Document.document_id == scan.document_id).first()
    doc = verify_document_access(doc, current_user, db, ip)

    db_items = db.query(DetectedData).filter(DetectedData.scan_id == scan_id).all()
    if req.detection_ids is not None:
        selected_ids = set(req.detection_ids)
        for item in db_items:
            item.is_selected_for_mask = item.detection_id in selected_ids
        selected_hashes = {item.entity_hash for item in db_items if item.detection_id in selected_ids}
    else:
        selected_hashes = {item.entity_hash for item in db_items if item.is_selected_for_mask}

    # Re-extract in memory to obtain raw values transiently without storing plaintext in DB
    raw_bytes = decrypt_bytes(open(doc.file_path, "rb").read())
    pages, _ = extract_document_text(raw_bytes, doc.file_type)
    custom_attrs = _get_active_custom_attributes(db)
    in_memory_entities, _ = scan_pages_for_sensitive_data(pages, custom_attributes=custom_attrs)
    entities_to_mask: List[DetectedEntity] = [
        ent for ent in in_memory_entities if ent.entity_hash in selected_hashes
    ]

    masked_pdf_bytes, masked_count, verification = create_masked_pdf(
        original_bytes=raw_bytes,
        file_type=doc.file_type,
        selected_entities=entities_to_mask,
        flatten=req.flatten,
    )

    encrypted_output = encrypt_bytes(masked_pdf_bytes)
    out_path = MASKED_DIR / f"{uuid.uuid4().hex}.enc"
    out_path.write_bytes(encrypted_output)

    masked_rec = MaskedDocument(
        document_id=doc.document_id,
        scan_id=scan.scan_id,
        output_path=str(out_path),
        masked_count=masked_count,
        verification_passed=verification["verification_passed"],
        verification_details=json.dumps(verification),
    )
    db.add(masked_rec)
    db.flush()
    doc.status = "Masked"

    existing_vers = db.query(DocumentVersion).filter(DocumentVersion.document_id == doc.document_id).count()
    base_name = doc.file_name.rsplit(".", 1)[0]
    db.add(
        DocumentVersion(
            document_id=doc.document_id,
            version_number=existing_vers + 1,
            version_type="Masked",
            file_name=f"{base_name}_MASKED.pdf",
            file_path=masked_rec.output_path,
            file_sha256=hashlib.sha256(masked_pdf_bytes).hexdigest(),
            risk_score=0 if verification["verification_passed"] else scan.risk_score,
            risk_level="Low" if verification["verification_passed"] else scan.risk_level,
            total_detected=0 if verification["verification_passed"] else scan.total_detected,
            scan_id=scan.scan_id,
            masked_id=masked_rec.masked_id,
            uploaded_by=current_user.user_id,
        )
    )
    db.commit()
    db.refresh(masked_rec)

    record_audit(
        db=db,
        action="MASK_DOCUMENT",
        user_id=current_user.user_id,
        organization_id=current_user.organization_id,
        document_id=doc.document_id,
        ip_address=ip,
        details=f"Masked {len(entities_to_mask)} entities; verification_passed={verification['verification_passed']}",
    )

    return {
        "masked_id": masked_rec.masked_id,
        "document_id": doc.document_id,
        "scan_id": scan.scan_id,
        "masked_count": masked_rec.masked_count,
        "verification_passed": masked_rec.verification_passed,
        "verification_details": verification,
        "created_at": masked_rec.created_at.isoformat(),
    }


@app.get("/api/masked/{masked_id}/download")
def download_masked_document(
    masked_id: int,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    ip = get_client_ip(request)
    masked_rec = db.query(MaskedDocument).filter(MaskedDocument.masked_id == masked_id).first()
    if not masked_rec:
        raise HTTPException(status_code=404, detail="Masked document not found.")

    doc = db.query(Document).filter(Document.document_id == masked_rec.document_id).first()
    doc = verify_document_access(doc, current_user, db, ip)

    pdf_bytes = decrypt_bytes(open(masked_rec.output_path, "rb").read())
    base_name = doc.file_name.rsplit(".", 1)[0]
    download_name = f"{base_name}_MASKED.pdf"

    record_audit(
        db=db,
        action="DOWNLOAD_MASKED_DOCUMENT",
        user_id=current_user.user_id,
        organization_id=current_user.organization_id,
        document_id=doc.document_id,
        ip_address=ip,
        details=f"Downloaded masked output #{masked_id}",
    )

    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{download_name}"'},
    )


@app.get("/api/scans/{scan_id}/report")
def download_privacy_report(
    scan_id: int,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    ip = get_client_ip(request)
    scan = db.query(ScanResult).filter(ScanResult.scan_id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan result not found.")
    doc = db.query(Document).filter(Document.document_id == scan.document_id).first()
    doc = verify_document_access(doc, current_user, db, ip)

    org = db.query(Organization).filter(Organization.organization_id == current_user.organization_id).first()
    detections = db.query(DetectedData).filter(DetectedData.scan_id == scan_id).all()

    report_pdf = generate_privacy_report_pdf(
        doc_name=doc.file_name,
        org_name=org.organization_name if org else "SME",
        scan_id=scan.scan_id,
        risk_score=scan.risk_score,
        risk_level=scan.risk_level,
        ocr_engine=scan.ocr_engine_used,
        detections=detections,
    )

    record_audit(
        db=db,
        action="DOWNLOAD_PRIVACY_REPORT",
        user_id=current_user.user_id,
        organization_id=current_user.organization_id,
        document_id=doc.document_id,
        ip_address=ip,
        details=f"Downloaded privacy scan report for scan #{scan_id}",
    )

    return Response(
        content=report_pdf,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="DataVault_Report_Scan_{scan_id}.pdf"'},
    )


@app.delete("/api/documents/{document_id}")
def delete_document(
    document_id: int,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    ip = get_client_ip(request)
    doc = db.query(Document).filter(Document.document_id == document_id).first()
    doc = verify_document_access(doc, current_user, db, ip)

    # Remove encrypted files from disk
    if doc.file_path and os.path.exists(doc.file_path):
        os.remove(doc.file_path)
    for m in doc.masked_documents:
        if m.output_path and os.path.exists(m.output_path):
            os.remove(m.output_path)

    doc_name = doc.file_name
    db.delete(doc)
    db.commit()

    record_audit(
        db=db,
        action="DELETE_DOCUMENT",
        user_id=current_user.user_id,
        organization_id=current_user.organization_id,
        document_id=document_id,
        ip_address=ip,
        details=f"Securely deleted document '{doc_name}' and encrypted artifacts",
    )
    return {"message": "Document and encrypted artifacts permanently deleted."}


# -------------------- Dashboard & Admin Endpoints --------------------

@app.get("/api/dashboard")
def get_dashboard(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    org_id = current_user.organization_id
    docs = db.query(Document).filter(Document.organization_id == org_id).all()
    doc_ids = [d.document_id for d in docs]

    scans = db.query(ScanResult).filter(ScanResult.document_id.in_(doc_ids)).all() if doc_ids else []
    masked_count = db.query(MaskedDocument).filter(MaskedDocument.document_id.in_(doc_ids)).count() if doc_ids else 0

    total_sensitive = sum(s.total_detected for s in scans)
    high_risk_docs = sum(1 for s in scans if s.risk_level == "High")
    critical_risk_docs = sum(1 for s in scans if s.risk_level == "Critical")
    avg_risk = round(sum(s.risk_score for s in scans) / len(scans), 1) if scans else 0

    now_utc = datetime.now(timezone.utc)
    active_sharing_links = sum(
        1
        for l in db.query(SecureSharingLink).filter(SecureSharingLink.organization_id == org_id, SecureSharingLink.is_revoked == False).all()
        if (l.expires_at.replace(tzinfo=timezone.utc) if l.expires_at.tzinfo is None else l.expires_at) > now_utc and l.access_count < l.max_accesses
    )
    recent_sec = (
        db.query(AuditLog)
        .filter(AuditLog.organization_id == org_id)
        .order_by(AuditLog.created_at.desc())
        .limit(8)
        .all()
    )

    category_totals = {}
    risk_distribution = {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
    for s in scans:
        risk_distribution[s.risk_level] = risk_distribution.get(s.risk_level, 0) + 1
        bd = json.loads(s.category_breakdown or "{}")
        for k, v in bd.items():
            category_totals[k] = category_totals.get(k, 0) + v

    recent_scans = []
    for s in sorted(scans, key=lambda x: x.scanned_at, reverse=True)[:8]:
        doc = next((d for d in docs if d.document_id == s.document_id), None)
        recent_scans.append(
            {
                "scan_id": s.scan_id,
                "document_id": s.document_id,
                "file_name": doc.file_name if doc else "Unknown",
                "file_type": doc.file_type if doc else "PDF",
                "risk_score": s.risk_score,
                "risk_level": s.risk_level,
                "total_detected": s.total_detected,
                "status": doc.status if doc else "Scanned",
                "scanned_at": s.scanned_at.isoformat(),
            }
        )

    admin_stats = None
    if current_user.role == "admin":
        admin_stats = {
            "total_organizations": db.query(Organization).count(),
            "total_users": db.query(User).count(),
            "system_total_documents": db.query(Document).count(),
            "open_security_alerts": db.query(SecurityAlert).filter(SecurityAlert.resolved == False).count(),
        }

    return {
        "kpis": {
            "total_documents_scanned": len(scans),
            "total_documents_uploaded": len(docs),
            "sensitive_information_detected": total_sensitive,
            "high_risk_documents": high_risk_docs,
            "critical_risk_documents": critical_risk_docs,
            "masked_documents": masked_count,
            "active_sharing_links": active_sharing_links,
            "average_risk_score": avg_risk,
        },
        "category_totals": [{"category": k, "count": v} for k, v in category_totals.items()],
        "risk_distribution": [{"level": k, "count": v} for k, v in risk_distribution.items()],
        "recent_scans": recent_scans,
        "recent_security_activities": [
            {
                "log_id": a.log_id,
                "action": a.action,
                "severity": a.severity,
                "details": a.details,
                "created_at": a.created_at.isoformat(),
            }
            for a in recent_sec
        ],
        "admin_stats": admin_stats,
    }


@app.get("/api/audit-logs")
def get_audit_logs(
    limit: int = Query(100, ge=1, le=500),
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    logs = db.query(AuditLog).order_by(AuditLog.created_at.desc()).limit(limit).all()
    users_map = {u.user_id: u.email for u in db.query(User).all()}
    return {
        "audit_logs": [
            {
                "log_id": l.log_id,
                "user_email": users_map.get(l.user_id, "System/Anonymous"),
                "organization_id": l.organization_id,
                "document_id": l.document_id,
                "action": l.action,
                "severity": l.severity,
                "ip_address": l.ip_address,
                "details": l.details,
                "created_at": l.created_at.isoformat(),
            }
            for l in logs
        ]
    }


@app.get("/api/admin/users")
def list_users(admin_user: User = Depends(require_admin), db: Session = Depends(get_db)):
    users = db.query(User).order_by(User.created_at.desc()).all()
    orgs = {o.organization_id: o.organization_name for o in db.query(Organization).all()}
    return {
        "users": [
            {
                "user_id": u.user_id,
                "full_name": u.full_name,
                "email": u.email,
                "role": u.role,
                "is_active": u.is_active,
                "organization_id": u.organization_id,
                "organization_name": orgs.get(u.organization_id, ""),
                "created_at": u.created_at.isoformat(),
            }
            for u in users
        ]
    }


@app.patch("/api/admin/users/{user_id}/toggle")
def toggle_user_status(
    user_id: int,
    request: Request,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    if user_id == admin_user.user_id:
        raise HTTPException(status_code=400, detail="Cannot deactivate your own admin account.")
    target = db.query(User).filter(User.user_id == user_id).first()
    if not target:
        raise HTTPException(status_code=404, detail="User not found.")
    target.is_active = not target.is_active
    db.commit()
    record_audit(
        db=db,
        action="ADMIN_TOGGLE_USER",
        user_id=admin_user.user_id,
        organization_id=admin_user.organization_id,
        severity="WARNING",
        ip_address=get_client_ip(request),
        details=f"Set user {target.email} active={target.is_active}",
    )
    return {"user_id": target.user_id, "is_active": target.is_active}


@app.get("/api/admin/alerts")
def get_security_alerts(admin_user: User = Depends(require_admin), db: Session = Depends(get_db)):
    alerts = db.query(SecurityAlert).order_by(SecurityAlert.created_at.desc()).limit(100).all()
    return {
        "alerts": [
            {
                "alert_id": a.alert_id,
                "alert_type": a.alert_type,
                "description": a.description,
                "ip_address": a.ip_address,
                "resolved": a.resolved,
                "created_at": a.created_at.isoformat(),
            }
            for a in alerts
        ]
    }


@app.get("/api/admin/attributes")
def list_scan_attributes(admin_user: User = Depends(require_admin), db: Session = Depends(get_db)):
    attrs = db.query(ScanAttribute).order_by(ScanAttribute.created_at.desc()).all()
    return {
        "attributes": [
            {
                "attribute_id": a.attribute_id,
                "attribute_name": a.attribute_name,
                "data_category": a.data_category,
                "pattern_type": a.pattern_type,
                "pattern_value": a.pattern_value,
                "sensitivity_level": a.sensitivity_level,
                "is_active": a.is_active,
                "created_at": a.created_at.isoformat(),
            }
            for a in attrs
        ]
    }


@app.post("/api/admin/attributes", status_code=status.HTTP_201_CREATED)
def create_scan_attribute(
    req: ScanAttributeCreate,
    request: Request,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    if req.pattern_type == "regex":
        try:
            re.compile(req.pattern_value)
        except re.error as exc:
            raise HTTPException(status_code=400, detail=f"Invalid regex pattern: {exc}")

    attr = ScanAttribute(
        attribute_name=req.attribute_name.strip(),
        data_category=req.data_category.strip(),
        pattern_type=req.pattern_type,
        pattern_value=req.pattern_value.strip(),
        sensitivity_level=req.sensitivity_level,
        is_active=True,
    )
    db.add(attr)
    db.commit()
    db.refresh(attr)

    record_audit(
        db=db,
        action="ADMIN_ADD_MASK_ATTRIBUTE",
        user_id=admin_user.user_id,
        organization_id=admin_user.organization_id,
        ip_address=get_client_ip(request),
        details=f"Added masking attribute '{attr.attribute_name}' ({attr.pattern_type})",
    )
    return {
        "attribute_id": attr.attribute_id,
        "attribute_name": attr.attribute_name,
        "data_category": attr.data_category,
        "pattern_type": attr.pattern_type,
        "pattern_value": attr.pattern_value,
        "sensitivity_level": attr.sensitivity_level,
        "is_active": attr.is_active,
    }


@app.patch("/api/admin/attributes/{attribute_id}/toggle")
def toggle_scan_attribute(
    attribute_id: int,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    attr = db.query(ScanAttribute).filter(ScanAttribute.attribute_id == attribute_id).first()
    if not attr:
        raise HTTPException(status_code=404, detail="Attribute not found.")
    attr.is_active = not attr.is_active
    db.commit()
    return {"attribute_id": attr.attribute_id, "is_active": attr.is_active}


@app.delete("/api/admin/attributes/{attribute_id}")
def delete_scan_attribute(
    attribute_id: int,
    request: Request,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    attr = db.query(ScanAttribute).filter(ScanAttribute.attribute_id == attribute_id).first()
    if not attr:
        raise HTTPException(status_code=404, detail="Attribute not found.")
    name = attr.attribute_name
    db.delete(attr)
    db.commit()
    record_audit(
        db=db,
        action="ADMIN_DELETE_MASK_ATTRIBUTE",
        user_id=admin_user.user_id,
        organization_id=admin_user.organization_id,
        severity="WARNING",
        ip_address=get_client_ip(request),
        details=f"Deleted masking attribute '{name}'",
    )
    return {"message": "Masking attribute deleted."}


# -------------------- Production SPA Frontend Serving --------------------
from pathlib import Path as _Path

_FRONTEND_DIST = _Path(__file__).resolve().parent.parent.parent / "frontend" / "dist"
if _FRONTEND_DIST.exists():
    _assets_dir = _FRONTEND_DIST / "assets"
    if _assets_dir.exists():
        app.mount("/assets", StaticFiles(directory=str(_assets_dir)), name="frontend-assets")

    @app.get("/{full_path:path}", include_in_schema=False)
    def serve_spa(full_path: str):
        if full_path.startswith("api/"):
            raise HTTPException(status_code=404, detail="API endpoint not found.")
        candidate = _FRONTEND_DIST / full_path
        if full_path and candidate.exists() and candidate.is_file():
            return FileResponse(str(candidate))
        return FileResponse(str(_FRONTEND_DIST / "index.html"))
