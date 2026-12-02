import difflib
import hashlib
import json
import uuid
from typing import Optional

import fitz
from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, UploadFile, status
from fastapi.responses import Response
from sqlalchemy.orm import Session

from app.ai_engine import scan_pages_for_sensitive_data
from app.config import ORIGINALS_DIR
from app.database import get_db
from app.models import (
    DetectedData,
    Document,
    DocumentVersion,
    MaskedDocument,
    ScanAttribute,
    ScanResult,
    User,
)
from app.ocr_engine import extract_document_text
from app.security import (
    decrypt_bytes,
    encrypt_bytes,
    get_client_ip,
    get_current_user,
    record_audit,
    validate_uploaded_file,
    verify_document_access,
)

router = APIRouter(tags=["Document Version Comparison"])


def _ensure_versions_backfilled(doc: Document, db: Session) -> list[DocumentVersion]:
    """Ensure existing documents created before Module 5 have DocumentVersion rows."""
    existing = (
        db.query(DocumentVersion)
        .filter(DocumentVersion.document_id == doc.document_id)
        .order_by(DocumentVersion.version_number.asc())
        .all()
    )
    if existing:
        return existing

    latest_scan = (
        db.query(ScanResult)
        .filter(ScanResult.document_id == doc.document_id)
        .order_by(ScanResult.scanned_at.asc())
        .first()
    )
    v1 = DocumentVersion(
        document_id=doc.document_id,
        version_number=1,
        version_type="Original",
        file_name=doc.file_name,
        file_path=doc.file_path,
        file_sha256=doc.file_sha256,
        risk_score=latest_scan.risk_score if latest_scan else 0,
        risk_level=latest_scan.risk_level if latest_scan else "Low",
        total_detected=latest_scan.total_detected if latest_scan else 0,
        scan_id=latest_scan.scan_id if latest_scan else None,
        uploaded_by=doc.user_id,
    )
    db.add(v1)
    db.flush()

    masks = (
        db.query(MaskedDocument)
        .filter(MaskedDocument.document_id == doc.document_id)
        .order_by(MaskedDocument.created_at.asc())
        .all()
    )
    v_num = 2
    for m in masks:
        base = doc.file_name.rsplit(".", 1)[0]
        db.add(
            DocumentVersion(
                document_id=doc.document_id,
                version_number=v_num,
                version_type="Masked",
                file_name=f"{base}_MASKED.pdf",
                file_path=m.output_path,
                file_sha256=hashlib.sha256(open(m.output_path, "rb").read()).hexdigest(),
                risk_score=0 if m.verification_passed else (latest_scan.risk_score if latest_scan else 0),
                risk_level="Low" if m.verification_passed else (latest_scan.risk_level if latest_scan else "Low"),
                total_detected=0 if m.verification_passed else (latest_scan.total_detected if latest_scan else 0),
                scan_id=m.scan_id,
                masked_id=m.masked_id,
                uploaded_by=doc.user_id,
            )
        )
        v_num += 1
    db.commit()
    return (
        db.query(DocumentVersion)
        .filter(DocumentVersion.document_id == doc.document_id)
        .order_by(DocumentVersion.version_number.asc())
        .all()
    )


@router.get("/api/versions/{document_id}")
def list_document_versions(
    document_id: int,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    doc = db.query(Document).filter(Document.document_id == document_id).first()
    doc = verify_document_access(doc, current_user, db, get_client_ip(request))
    versions = _ensure_versions_backfilled(doc, db)
    users = {u.user_id: u.full_name for u in db.query(User).filter(User.organization_id == current_user.organization_id).all()}

    return {
        "document_id": doc.document_id,
        "file_name": doc.file_name,
        "versions": [
            {
                "version_id": v.version_id,
                "version_number": v.version_number,
                "version_type": v.version_type,
                "file_name": v.file_name,
                "file_sha256": v.file_sha256[:16] + "...",
                "risk_score": v.risk_score,
                "risk_level": v.risk_level,
                "total_detected": v.total_detected,
                "scan_id": v.scan_id,
                "masked_id": v.masked_id,
                "uploaded_by": users.get(v.uploaded_by, "User"),
                "created_at": v.created_at.isoformat(),
            }
            for v in versions
        ],
    }


@router.post("/api/versions/{document_id}/upload", status_code=status.HTTP_201_CREATED)
async def upload_new_version(
    document_id: int,
    request: Request,
    file: UploadFile = File(...),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    ip = get_client_ip(request)
    doc = db.query(Document).filter(Document.document_id == document_id).first()
    doc = verify_document_access(doc, current_user, db, ip)
    versions = _ensure_versions_backfilled(doc, db)
    next_num = max(v.version_number for v in versions) + 1

    raw_bytes = await file.read()
    safe_name, file_type = validate_uploaded_file(file.filename or "version.bin", raw_bytes)
    sha256_hex = hashlib.sha256(raw_bytes).hexdigest()
    enc_path = ORIGINALS_DIR / f"{uuid.uuid4().hex}.enc"
    enc_path.write_bytes(encrypt_bytes(raw_bytes))

    custom_attrs = [
        {
            "attribute_name": r.attribute_name,
            "data_category": r.data_category,
            "pattern_type": r.pattern_type,
            "pattern_value": r.pattern_value,
            "sensitivity_level": r.sensitivity_level,
            "is_active": r.is_active,
        }
        for r in db.query(ScanAttribute).filter(ScanAttribute.is_active == True).all()
    ]
    pages, engine_used = extract_document_text(raw_bytes, file_type)
    detections, risk_report = scan_pages_for_sensitive_data(pages, custom_attributes=custom_attrs)

    scan = ScanResult(
        document_id=doc.document_id,
        risk_score=risk_report["risk_score"],
        risk_level=risk_report["risk_level"],
        total_detected=risk_report["total_detected"],
        category_breakdown=json.dumps(risk_report["category_breakdown"]),
        ocr_engine_used=engine_used,
        ai_summary=f"Version v{next_num} scan: {risk_report['total_detected']} item(s), Risk {risk_report['risk_score']}/100 ({risk_report['risk_level']}).",
    )
    db.add(scan)
    db.flush()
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

    new_ver = DocumentVersion(
        document_id=doc.document_id,
        version_number=next_num,
        version_type="Updated",
        file_name=safe_name,
        file_path=str(enc_path),
        file_sha256=sha256_hex,
        risk_score=scan.risk_score,
        risk_level=scan.risk_level,
        total_detected=scan.total_detected,
        scan_id=scan.scan_id,
        uploaded_by=current_user.user_id,
    )
    db.add(new_ver)
    db.commit()
    db.refresh(new_ver)

    record_audit(
        db=db,
        action="VERSION_UPLOADED",
        user_id=current_user.user_id,
        organization_id=current_user.organization_id,
        document_id=doc.document_id,
        ip_address=ip,
        details=f"Uploaded version v{next_num} ({safe_name})",
    )
    return {"version_id": new_ver.version_id, "version_number": new_ver.version_number}


@router.get("/api/versions/{document_id}/{version_id}/preview")
def preview_version(
    document_id: int,
    version_id: int,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    doc = db.query(Document).filter(Document.document_id == document_id).first()
    doc = verify_document_access(doc, current_user, db, get_client_ip(request))
    ver = (
        db.query(DocumentVersion)
        .filter(DocumentVersion.version_id == version_id, DocumentVersion.document_id == doc.document_id)
        .first()
    )
    if not ver:
        raise HTTPException(status_code=404, detail="Version not found.")

    raw_bytes = decrypt_bytes(open(ver.file_path, "rb").read())
    ft = "PDF" if ver.version_type == "Masked" else doc.file_type.upper()
    if ft == "PDF":
        pdf = fitz.open(stream=raw_bytes, filetype="pdf")
        try:
            pix = pdf[0].get_pixmap(dpi=130)
            return Response(content=pix.tobytes("png"), media_type="image/png")
        finally:
            pdf.close()
    if ft in {"JPG", "JPEG", "PNG"}:
        return Response(content=raw_bytes, media_type="image/png" if ft == "PNG" else "image/jpeg")
    pages, _ = extract_document_text(raw_bytes, ft)
    return {"text_preview": pages[0].text if pages else ""}


@router.get("/api/versions/{document_id}/compare")
def compare_versions(
    document_id: int,
    request: Request,
    left_version_id: int = Query(...),
    right_version_id: int = Query(...),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    ip = get_client_ip(request)
    doc = db.query(Document).filter(Document.document_id == document_id).first()
    doc = verify_document_access(doc, current_user, db, ip)

    left = db.query(DocumentVersion).filter(DocumentVersion.version_id == left_version_id, DocumentVersion.document_id == doc.document_id).first()
    right = db.query(DocumentVersion).filter(DocumentVersion.version_id == right_version_id, DocumentVersion.document_id == doc.document_id).first()
    if not left or not right:
        raise HTTPException(status_code=404, detail="Selected versions not found.")

    custom_attrs = [
        {
            "attribute_name": r.attribute_name,
            "data_category": r.data_category,
            "pattern_type": r.pattern_type,
            "pattern_value": r.pattern_value,
            "sensitivity_level": r.sensitivity_level,
            "is_active": r.is_active,
        }
        for r in db.query(ScanAttribute).filter(ScanAttribute.is_active == True).all()
    ]

    def _inspect_version(ver: DocumentVersion):
        ft = "PDF" if ver.version_type == "Masked" else doc.file_type
        raw = decrypt_bytes(open(ver.file_path, "rb").read())
        pages, eng = extract_document_text(raw, ft)
        dets, risk = scan_pages_for_sensitive_data(pages, custom_attributes=custom_attrs)
        # If Masked version has verified MaskedDocument record, cross-check
        verified_mask = False
        if ver.masked_id:
            m = db.query(MaskedDocument).filter(MaskedDocument.masked_id == ver.masked_id).first()
            verified_mask = bool(m and m.verification_passed)
        text_lines = "\n".join(p.text for p in pages).splitlines()
        return dets, risk, text_lines, verified_mask

    l_dets, l_risk, l_lines, _ = _inspect_version(left)
    r_dets, r_risk, r_lines, r_verified_mask = _inspect_version(right)

    l_map = {d.entity_hash: d for d in l_dets}
    r_map = {d.entity_hash: d for d in r_dets}

    removed_masked = [
        {"entity_type": d.entity_type, "data_category": d.data_category, "masked_value": d.masked_value, "page_number": d.page_number}
        for h, d in l_map.items() if h not in r_map
    ]
    newly_detected = [
        {"entity_type": d.entity_type, "data_category": d.data_category, "masked_value": d.masked_value, "page_number": d.page_number}
        for h, d in r_map.items() if h not in l_map
    ]
    still_present = [
        {"entity_type": d.entity_type, "data_category": d.data_category, "masked_value": d.masked_value, "page_number": d.page_number}
        for h, d in r_map.items() if h in l_map
    ]

    diff_lines = list(difflib.unified_diff(l_lines[:80], r_lines[:80], fromfile=f"v{left.version_number}", tofile=f"v{right.version_number}", lineterm=""))[:60]

    verification_passed = (len(still_present) == 0 and len(r_dets) == 0) or (right.version_type == "Masked" and r_verified_mask and len(still_present) == 0)

    summary = (
        f"Document protection analysis completed. "
        f"Left (v{left.version_number} {left.version_type}): {len(l_dets)} sensitive item(s), Risk {l_risk['risk_level']} ({l_risk['risk_score']}/100). "
        f"Right (v{right.version_number} {right.version_type}): {len(removed_masked)} item(s) removed/masked, {len(still_present)} item(s) still present, Risk {r_risk['risk_level']} ({r_risk['risk_score']}/100). "
        f"Verification: {'Passed — no selected sensitive data detected in protected output.' if verification_passed else 'Sensitive items remain exposed in the target version.'}"
    )

    record_audit(
        db=db,
        action="VERSION_COMPARED",
        user_id=current_user.user_id,
        organization_id=current_user.organization_id,
        document_id=doc.document_id,
        ip_address=ip,
        details=f"Compared v{left.version_number} vs v{right.version_number}",
    )

    return {
        "document_id": doc.document_id,
        "left": {
            "version_id": left.version_id,
            "version_number": left.version_number,
            "version_type": left.version_type,
            "file_name": left.file_name,
            "risk_score": l_risk["risk_score"],
            "risk_level": l_risk["risk_level"],
            "total_detected": len(l_dets),
        },
        "right": {
            "version_id": right.version_id,
            "version_number": right.version_number,
            "version_type": right.version_type,
            "file_name": right.file_name,
            "risk_score": r_risk["risk_score"],
            "risk_level": r_risk["risk_level"],
            "total_detected": len(r_dets),
        },
        "removed_or_masked": removed_masked,
        "newly_detected": newly_detected,
        "still_present": still_present,
        "risk_score_delta": r_risk["risk_score"] - l_risk["risk_score"],
        "verification_passed": verification_passed,
        "text_diff": diff_lines,
        "summary": summary,
    }
