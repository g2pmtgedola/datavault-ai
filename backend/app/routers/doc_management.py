from datetime import datetime, timedelta, timezone
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import (
    AuditLog,
    DetectedData,
    Document,
    DocumentFolder,
    DocumentTag,
    DocumentTagAssignment,
    DocumentVersion,
    MaskedDocument,
    ScanResult,
    User,
)
from app.security import get_client_ip, get_current_user, record_audit, verify_document_access

router = APIRouter(tags=["Smart Document Management"])

VALID_CATEGORIES = [
    "Human Resources",
    "Finance",
    "Customer Records",
    "Contracts",
    "Administration",
    "General Documents",
]


class FolderCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)


class FolderRename(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)


class TagCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=60)
    color: str = Field("sky", max_length=20)


class OrganizeDocRequest(BaseModel):
    folder_id: Optional[int] = None
    category: Optional[str] = None


class AssignTagsRequest(BaseModel):
    tag_ids: List[int]


def compute_protection_status(doc: Document, latest_scan: Optional[ScanResult], latest_masked: Optional[MaskedDocument]) -> str:
    if doc.status in {"Scanning", "Processing Failed"}:
        return doc.status
    if latest_masked and latest_masked.verification_passed:
        return "Protected"
    if latest_scan:
        if latest_scan.risk_level in {"Medium", "High", "Critical"} or latest_scan.total_detected > 0:
            return "Requires Protection"
        return "Scanned"
    return doc.status or "Uploaded"


# -------------------- Folders --------------------

@router.get("/api/folders")
def list_folders(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    folders = (
        db.query(DocumentFolder)
        .filter(DocumentFolder.organization_id == current_user.organization_id)
        .order_by(DocumentFolder.name.asc())
        .all()
    )
    return {
        "folders": [
            {
                "folder_id": f.folder_id,
                "name": f.name,
                "doc_count": db.query(Document).filter(Document.folder_id == f.folder_id).count(),
                "created_at": f.created_at.isoformat(),
            }
            for f in folders
        ]
    }


@router.post("/api/folders", status_code=status.HTTP_201_CREATED)
def create_folder(
    req: FolderCreate,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    folder = DocumentFolder(
        organization_id=current_user.organization_id,
        name=req.name.strip(),
        created_by=current_user.user_id,
    )
    db.add(folder)
    db.commit()
    db.refresh(folder)
    record_audit(
        db=db,
        action="CREATE_FOLDER",
        user_id=current_user.user_id,
        organization_id=current_user.organization_id,
        ip_address=get_client_ip(request),
        details=f"Created folder '{folder.name}'",
    )
    return {"folder_id": folder.folder_id, "name": folder.name, "doc_count": 0}


@router.patch("/api/folders/{folder_id}")
def rename_folder(
    folder_id: int,
    req: FolderRename,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    folder = (
        db.query(DocumentFolder)
        .filter(
            DocumentFolder.folder_id == folder_id,
            DocumentFolder.organization_id == current_user.organization_id,
        )
        .first()
    )
    if not folder:
        raise HTTPException(status_code=404, detail="Folder not found.")
    folder.name = req.name.strip()
    db.commit()
    return {"folder_id": folder.folder_id, "name": folder.name}


@router.delete("/api/folders/{folder_id}")
def delete_folder(
    folder_id: int,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    folder = (
        db.query(DocumentFolder)
        .filter(
            DocumentFolder.folder_id == folder_id,
            DocumentFolder.organization_id == current_user.organization_id,
        )
        .first()
    )
    if not folder:
        raise HTTPException(status_code=404, detail="Folder not found.")
    # Move documents back to root (folder_id = None) before deleting folder
    db.query(Document).filter(Document.folder_id == folder_id).update({"folder_id": None})
    name = folder.name
    db.delete(folder)
    db.commit()
    record_audit(
        db=db,
        action="DELETE_FOLDER",
        user_id=current_user.user_id,
        organization_id=current_user.organization_id,
        ip_address=get_client_ip(request),
        details=f"Deleted folder '{name}'",
    )
    return {"message": "Folder deleted; documents moved to root library."}


# -------------------- Tags --------------------

@router.get("/api/tags")
def list_tags(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    tags = (
        db.query(DocumentTag)
        .filter(DocumentTag.organization_id == current_user.organization_id)
        .order_by(DocumentTag.name.asc())
        .all()
    )
    return {
        "tags": [
            {"tag_id": t.tag_id, "name": t.name, "color": t.color}
            for t in tags
        ]
    }


@router.post("/api/tags", status_code=status.HTTP_201_CREATED)
def create_tag(
    req: TagCreate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    tag = DocumentTag(
        organization_id=current_user.organization_id,
        name=req.name.strip(),
        color=req.color.strip(),
    )
    db.add(tag)
    db.commit()
    db.refresh(tag)
    return {"tag_id": tag.tag_id, "name": tag.name, "color": tag.color}


@router.post("/api/documents/{document_id}/tags")
def assign_tags_to_document(
    document_id: int,
    req: AssignTagsRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    doc = db.query(Document).filter(Document.document_id == document_id).first()
    doc = verify_document_access(doc, current_user, db, get_client_ip(request))

    valid_tags = (
        db.query(DocumentTag)
        .filter(
            DocumentTag.organization_id == current_user.organization_id,
            DocumentTag.tag_id.in_(req.tag_ids),
        )
        .all()
    )
    db.query(DocumentTagAssignment).filter(DocumentTagAssignment.document_id == doc.document_id).delete()
    for t in valid_tags:
        db.add(DocumentTagAssignment(document_id=doc.document_id, tag_id=t.tag_id))
    db.commit()
    return {"document_id": doc.document_id, "tags": [{"tag_id": t.tag_id, "name": t.name, "color": t.color} for t in valid_tags]}


@router.patch("/api/documents/{document_id}/organize")
def organize_document(
    document_id: int,
    req: OrganizeDocRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    doc = db.query(Document).filter(Document.document_id == document_id).first()
    doc = verify_document_access(doc, current_user, db, get_client_ip(request))

    if req.folder_id is not None:
        if req.folder_id == 0:
            doc.folder_id = None
        else:
            folder = (
                db.query(DocumentFolder)
                .filter(
                    DocumentFolder.folder_id == req.folder_id,
                    DocumentFolder.organization_id == current_user.organization_id,
                )
                .first()
            )
            if not folder:
                raise HTTPException(status_code=404, detail="Target folder not found.")
            doc.folder_id = folder.folder_id

    if req.category is not None:
        if req.category not in VALID_CATEGORIES:
            raise HTTPException(status_code=400, detail="Invalid document category.")
        doc.category = req.category

    db.commit()
    return {"document_id": doc.document_id, "folder_id": doc.folder_id, "category": doc.category}


# -------------------- Library Search, Filter & Pagination --------------------

@router.get("/api/library")
def get_document_library(
    q: str = Query("", max_length=150),
    folder_id: Optional[int] = Query(None),
    category: Optional[str] = Query(None),
    tag_id: Optional[int] = Query(None),
    filter_mode: str = Query("all"),  # all|safe|medium|high|critical|masked|unprotected|recent
    page: int = Query(1, ge=1),
    page_size: int = Query(10, ge=1, le=50),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    docs_query = db.query(Document).filter(Document.organization_id == current_user.organization_id)
    if folder_id is not None:
        if folder_id == 0:
            docs_query = docs_query.filter(Document.folder_id.is_(None))
        else:
            docs_query = docs_query.filter(Document.folder_id == folder_id)
    if category:
        docs_query = docs_query.filter(Document.category == category)

    all_docs = docs_query.order_by(Document.uploaded_at.desc()).all()
    users_map = {u.user_id: u.full_name for u in db.query(User).filter(User.organization_id == current_user.organization_id).all()}
    folders_map = {f.folder_id: f.name for f in db.query(DocumentFolder).filter(DocumentFolder.organization_id == current_user.organization_id).all()}

    q_lower = q.strip().lower()
    now = datetime.now(timezone.utc)
    recent_cutoff = now - timedelta(hours=24)

    enriched = []
    for d in all_docs:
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
        tag_rows = (
            db.query(DocumentTag)
            .join(DocumentTagAssignment, DocumentTag.tag_id == DocumentTagAssignment.tag_id)
            .filter(DocumentTagAssignment.document_id == d.document_id)
            .all()
        )
        tags_list = [{"tag_id": t.tag_id, "name": t.name, "color": t.color} for t in tag_rows]

        if tag_id is not None and not any(t["tag_id"] == tag_id for t in tags_list):
            continue

        prot_status = compute_protection_status(d, latest_scan, latest_masked)
        risk_level = latest_scan.risk_level if latest_scan else None
        risk_score = latest_scan.risk_score if latest_scan else None

        # Search matching (filename, category, tags, date, risk, status)
        if q_lower:
            searchable = " ".join(
                [
                    d.file_name.lower(),
                    d.category.lower(),
                    prot_status.lower(),
                    (risk_level or "").lower(),
                    d.uploaded_at.strftime("%Y-%m-%d"),
                    " ".join(t["name"].lower() for t in tags_list),
                ]
            )
            if q_lower not in searchable:
                continue

        # Filter mode
        if filter_mode == "safe" and not (latest_masked and latest_masked.verification_passed):
            continue
        elif filter_mode == "medium" and risk_level != "Medium":
            continue
        elif filter_mode == "high" and risk_level != "High":
            continue
        elif filter_mode == "critical" and risk_level != "Critical":
            continue
        elif filter_mode == "masked" and not latest_masked:
            continue
        elif filter_mode == "unprotected" and (latest_masked is not None):
            continue
        elif filter_mode == "recent":
            up_dt = d.uploaded_at.replace(tzinfo=timezone.utc) if d.uploaded_at.tzinfo is None else d.uploaded_at
            if up_dt < recent_cutoff:
                continue

        enriched.append(
            {
                "document_id": d.document_id,
                "file_name": d.file_name,
                "file_type": d.file_type,
                "file_size": d.file_size,
                "owner_name": users_map.get(d.user_id, "Organization User"),
                "folder_id": d.folder_id,
                "folder_name": folders_map.get(d.folder_id, "Root Library"),
                "category": d.category,
                "tags": tags_list,
                "uploaded_at": d.uploaded_at.isoformat(),
                "status": d.status,
                "protection_status": prot_status,
                "latest_scan_id": latest_scan.scan_id if latest_scan else None,
                "risk_score": risk_score,
                "risk_level": risk_level,
                "total_detected": latest_scan.total_detected if latest_scan else 0,
                "latest_masked_id": latest_masked.masked_id if latest_masked else None,
            }
        )

    total = len(enriched)
    start = (page - 1) * page_size
    end = start + page_size

    return {
        "items": enriched[start:end],
        "total": total,
        "page": page,
        "page_size": page_size,
        "total_pages": max(1, (total + page_size - 1) // page_size),
        "categories": VALID_CATEGORIES,
    }


@router.get("/api/documents/{document_id}/details")
def get_document_details(
    document_id: int,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    doc = db.query(Document).filter(Document.document_id == document_id).first()
    doc = verify_document_access(doc, current_user, db, get_client_ip(request))

    owner = db.query(User).filter(User.user_id == doc.user_id).first()
    scans = db.query(ScanResult).filter(ScanResult.document_id == doc.document_id).order_by(ScanResult.scanned_at.desc()).all()
    masks = db.query(MaskedDocument).filter(MaskedDocument.document_id == doc.document_id).order_by(MaskedDocument.created_at.desc()).all()
    versions = db.query(DocumentVersion).filter(DocumentVersion.document_id == doc.document_id).order_by(DocumentVersion.version_number.desc()).all()
    audits = db.query(AuditLog).filter(AuditLog.document_id == doc.document_id).order_by(AuditLog.created_at.desc()).limit(25).all()

    latest_scan = scans[0] if scans else None
    detections = db.query(DetectedData).filter(DetectedData.scan_id == latest_scan.scan_id).all() if latest_scan else []
    tags = (
        db.query(DocumentTag)
        .join(DocumentTagAssignment, DocumentTag.tag_id == DocumentTagAssignment.tag_id)
        .filter(DocumentTagAssignment.document_id == doc.document_id)
        .all()
    )

    return {
        "document": {
            "document_id": doc.document_id,
            "file_name": doc.file_name,
            "file_type": doc.file_type,
            "file_size": doc.file_size,
            "file_sha256": doc.file_sha256,
            "category": doc.category,
            "folder_id": doc.folder_id,
            "owner_name": owner.full_name if owner else "Unknown",
            "status": doc.status,
            "protection_status": compute_protection_status(doc, latest_scan, masks[0] if masks else None),
            "uploaded_at": doc.uploaded_at.isoformat(),
            "tags": [{"tag_id": t.tag_id, "name": t.name, "color": t.color} for t in tags],
        },
        "scan_history": [
            {
                "scan_id": s.scan_id,
                "risk_score": s.risk_score,
                "risk_level": s.risk_level,
                "total_detected": s.total_detected,
                "ocr_engine_used": s.ocr_engine_used,
                "scanned_at": s.scanned_at.isoformat(),
            }
            for s in scans
        ],
        "detections": [
            {
                "detection_id": d.detection_id,
                "data_category": d.data_category,
                "entity_type": d.entity_type,
                "masked_value": d.masked_value,
                "confidence": d.confidence,
                "sensitivity_level": d.sensitivity_level,
                "page_number": d.page_number,
            }
            for d in detections
        ],
        "masking_history": [
            {
                "masked_id": m.masked_id,
                "masked_count": m.masked_count,
                "verification_passed": m.verification_passed,
                "created_at": m.created_at.isoformat(),
            }
            for m in masks
        ],
        "versions": [
            {
                "version_id": v.version_id,
                "version_number": v.version_number,
                "version_type": v.version_type,
                "file_name": v.file_name,
                "risk_score": v.risk_score,
                "risk_level": v.risk_level,
                "created_at": v.created_at.isoformat(),
            }
            for v in versions
        ],
        "security_activities": [
            {
                "log_id": a.log_id,
                "action": a.action,
                "severity": a.severity,
                "ip_address": a.ip_address,
                "details": a.details,
                "created_at": a.created_at.isoformat(),
            }
            for a in audits
        ],
    }
