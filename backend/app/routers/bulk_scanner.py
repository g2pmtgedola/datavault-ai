import hashlib
import io
import json
import uuid
from datetime import datetime, timezone
from typing import List, Tuple

from fastapi import APIRouter, BackgroundTasks, Depends, File, HTTPException, Request, UploadFile, status
from fastapi.responses import Response
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy.orm import Session

from app.ai_engine import scan_pages_for_sensitive_data
from app.config import ORIGINALS_DIR
from app.database import SessionLocal, get_db
from app.models import (
    DetectedData,
    Document,
    DocumentBatch,
    DocumentBatchItem,
    DocumentVersion,
    ScanAttribute,
    ScanResult,
    User,
)
from app.ocr_engine import extract_document_text
from app.security import encrypt_bytes, get_client_ip, get_current_user, record_audit, validate_uploaded_file

router = APIRouter(tags=["Bulk Document Scanner"])


def _process_batch_background(
    batch_id: int,
    org_id: int,
    user_id: int,
    files_payload: List[Tuple[int, str, bytes]],
):
    """Process each document in the batch independently; one failure never stops the batch."""
    db = SessionLocal()
    try:
        batch = db.query(DocumentBatch).filter(DocumentBatch.batch_id == batch_id).first()
        if not batch:
            return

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

        completed = 0
        failed = 0
        high_risk = 0

        for item_id, orig_name, raw_bytes in files_payload:
            item = db.query(DocumentBatchItem).filter(DocumentBatchItem.item_id == item_id).first()
            if not item:
                continue
            try:
                item.status = "Uploading"
                db.commit()

                safe_name, file_type = validate_uploaded_file(orig_name, raw_bytes)
                sha256_hex = hashlib.sha256(raw_bytes).hexdigest()
                enc_path = ORIGINALS_DIR / f"{uuid.uuid4().hex}.enc"
                enc_path.write_bytes(encrypt_bytes(raw_bytes))

                doc = Document(
                    organization_id=org_id,
                    user_id=user_id,
                    file_name=safe_name,
                    file_type=file_type,
                    file_size=len(raw_bytes),
                    file_sha256=sha256_hex,
                    file_path=str(enc_path),
                    status="Scanning",
                )
                db.add(doc)
                db.flush()
                item.document_id = doc.document_id
                item.status = "Processing"
                db.commit()

                item.status = "Scanning"
                db.commit()

                pages, engine_used = extract_document_text(raw_bytes, file_type)
                detections, risk_report = scan_pages_for_sensitive_data(pages, custom_attributes=custom_attrs)

                scan = ScanResult(
                    document_id=doc.document_id,
                    risk_score=risk_report["risk_score"],
                    risk_level=risk_report["risk_level"],
                    total_detected=risk_report["total_detected"],
                    category_breakdown=json.dumps(risk_report["category_breakdown"]),
                    ocr_engine_used=engine_used,
                    ai_summary=f"Bulk scan: {risk_report['total_detected']} item(s), Risk {risk_report['risk_score']}/100 ({risk_report['risk_level']}).",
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

                db.add(
                    DocumentVersion(
                        document_id=doc.document_id,
                        version_number=1,
                        version_type="Original",
                        file_name=doc.file_name,
                        file_path=doc.file_path,
                        file_sha256=doc.file_sha256,
                        risk_score=scan.risk_score,
                        risk_level=scan.risk_level,
                        total_detected=scan.total_detected,
                        scan_id=scan.scan_id,
                        uploaded_by=user_id,
                    )
                )

                doc.status = "Scanned"
                item.scan_id = scan.scan_id
                item.risk_level = scan.risk_level
                item.risk_score = scan.risk_score
                item.total_detected = scan.total_detected
                item.status = "Completed"
                completed += 1
                if scan.risk_level in {"High", "Critical"}:
                    high_risk += 1
                db.commit()

            except HTTPException as exc:
                item.status = "Failed"
                item.error_message = str(exc.detail)
                failed += 1
                db.commit()
            except Exception as exc:
                item.status = "Failed"
                item.error_message = f"Processing error: {str(exc)[:180]}"
                failed += 1
                db.commit()

        batch.completed_files = completed
        batch.failed_files = failed
        batch.high_risk_files = high_risk
        batch.status = "Completed" if failed == 0 else "Partial"
        batch.completed_at = datetime.now(timezone.utc)
        db.commit()
    finally:
        db.close()


@router.post("/api/bulk/scan", status_code=status.HTTP_202_ACCEPTED)
async def start_bulk_scan(
    request: Request,
    background_tasks: BackgroundTasks,
    files: List[UploadFile] = File(...),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if not files:
        raise HTTPException(status_code=400, detail="Please select at least one file.")

    batch = DocumentBatch(
        organization_id=current_user.organization_id,
        user_id=current_user.user_id,
        total_files=len(files),
        status="Processing",
    )
    db.add(batch)
    db.flush()

    payload = []
    for f in files:
        raw = await f.read()
        fname = f.filename or "document.bin"
        item = DocumentBatchItem(batch_id=batch.batch_id, file_name=fname, status="Waiting")
        db.add(item)
        db.flush()
        payload.append((item.item_id, fname, raw))

    db.commit()

    record_audit(
        db=db,
        action="BULK_SCAN_STARTED",
        user_id=current_user.user_id,
        organization_id=current_user.organization_id,
        ip_address=get_client_ip(request),
        details=f"Started batch #{batch.batch_id} with {len(files)} file(s)",
    )

    background_tasks.add_task(
        _process_batch_background,
        batch.batch_id,
        current_user.organization_id,
        current_user.user_id,
        payload,
    )

    return {"batch_id": batch.batch_id, "total_files": len(files), "status": "Processing"}


@router.get("/api/bulk/batches")
def list_batches(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    batches = (
        db.query(DocumentBatch)
        .filter(DocumentBatch.organization_id == current_user.organization_id)
        .order_by(DocumentBatch.created_at.desc())
        .limit(20)
        .all()
    )
    return {
        "batches": [
            {
                "batch_id": b.batch_id,
                "total_files": b.total_files,
                "completed_files": b.completed_files,
                "failed_files": b.failed_files,
                "high_risk_files": b.high_risk_files,
                "status": b.status,
                "created_at": b.created_at.isoformat(),
                "completed_at": b.completed_at.isoformat() if b.completed_at else None,
            }
            for b in batches
        ]
    }


@router.get("/api/bulk/batches/{batch_id}")
def get_batch_details(batch_id: int, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    batch = (
        db.query(DocumentBatch)
        .filter(
            DocumentBatch.batch_id == batch_id,
            DocumentBatch.organization_id == current_user.organization_id,
        )
        .first()
    )
    if not batch:
        raise HTTPException(status_code=404, detail="Batch not found.")

    items = db.query(DocumentBatchItem).filter(DocumentBatchItem.batch_id == batch_id).order_by(DocumentBatchItem.item_id.asc()).all()
    return {
        "batch_id": batch.batch_id,
        "total_files": batch.total_files,
        "completed_files": batch.completed_files,
        "failed_files": batch.failed_files,
        "high_risk_files": batch.high_risk_files,
        "status": batch.status,
        "created_at": batch.created_at.isoformat(),
        "items": [
            {
                "item_id": i.item_id,
                "document_id": i.document_id,
                "scan_id": i.scan_id,
                "file_name": i.file_name,
                "status": i.status,
                "risk_level": i.risk_level,
                "risk_score": i.risk_score,
                "total_detected": i.total_detected,
                "error_message": i.error_message,
            }
            for i in items
        ],
    }


@router.get("/api/bulk/batches/{batch_id}/report")
def download_batch_report(batch_id: int, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    batch = (
        db.query(DocumentBatch)
        .filter(
            DocumentBatch.batch_id == batch_id,
            DocumentBatch.organization_id == current_user.organization_id,
        )
        .first()
    )
    if not batch:
        raise HTTPException(status_code=404, detail="Batch not found.")
    items = db.query(DocumentBatchItem).filter(DocumentBatchItem.batch_id == batch_id).all()

    buf = io.BytesIO()
    pdf = SimpleDocTemplate(buf, pagesize=A4)
    from reportlab.lib.styles import getSampleStyleSheet
    styles = getSampleStyleSheet()
    elements = [
        Paragraph(f"<b>DATAVAULT AI — BULK SCAN SUMMARY REPORT (Batch #{batch_id})</b>", styles["Title"]),
        Spacer(1, 10),
        Paragraph(
            f"Total: {batch.total_files} | Completed: {batch.completed_files} | Failed: {batch.failed_files} | High/Critical Risk: {batch.high_risk_files}",
            styles["Normal"],
        ),
        Spacer(1, 14),
    ]
    rows = [["Document", "Status", "Risk Level", "Score", "Detections", "Notes"]]
    for i in items:
        rows.append([
            i.file_name[:32],
            i.status,
            i.risk_level or "-",
            str(i.risk_score) if i.risk_score is not None else "-",
            str(i.total_detected),
            (i.error_message or "OK")[:30],
        ])
    t = Table(rows, colWidths=[140, 65, 65, 45, 60, 125])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F3D5E")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
        ("PADDING", (0, 0), (-1, -1), 5),
    ]))
    elements.append(t)
    pdf.build(elements)

    return Response(
        content=buf.getvalue(),
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="DataVault_Bulk_Batch_{batch_id}.pdf"'},
    )
