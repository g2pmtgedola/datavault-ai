import json
from typing import Dict, List

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import (
    AiRiskRecommendation,
    DetectedData,
    Document,
    MaskedDocument,
    ScanResult,
    User,
)
from app.security import get_client_ip, get_current_user, record_audit, verify_document_access

router = APIRouter(tags=["AI Document Risk Advisor"])

CATEGORY_ADVISORY_KNOWLEDGE = {
    "Personal Identity": {
        "why_sensitive": "Contains government-issued identity numbers (MyKad/Passport) or full personal names that enable identity theft and PDPA 2010 (Act 709) violations.",
        "exposure_risk": "Unauthorized profiling, impersonation, fraudulent account opening, and statutory data breach penalties.",
        "recommended_action": "Mask IC/Passport numbers and personal identifiers before external distribution.",
    },
    "Financial Information": {
        "why_sensitive": "Contains bank account numbers or payment card numbers that directly expose financial assets.",
        "exposure_risk": "Financial fraud, unauthorized transactions, and targeted phishing.",
        "recommended_action": "Mandatory permanent redaction of all account and card numbers; share only masked versions via password-protected links.",
    },
    "Residential Information": {
        "why_sensitive": "Contains home addresses that reveal physical location of individuals.",
        "exposure_risk": "Stalking, physical security threats, and social engineering attacks.",
        "recommended_action": "Redact street numbers, taman, and postcode details before third-party sharing.",
    },
    "Contact Information": {
        "why_sensitive": "Contains direct phone numbers or personal email addresses.",
        "exposure_risk": "Spam, smishing/phishing campaigns, and unauthorized marketing.",
        "recommended_action": "Mask personal phone numbers and email addresses unless required for the recipient's explicit task.",
    },
    "Employment Information": {
        "why_sensitive": "Contains salary figures, KWSP/EPF, SOCSO, or employee IDs.",
        "exposure_risk": "Internal HR confidentiality breaches and salary disputes.",
        "recommended_action": "Restrict access to HR/authorized roles and mask salary & statutory IDs before external audit sharing.",
    },
    "Business Information": {
        "why_sensitive": "Contains company registration or confidential commercial clauses.",
        "exposure_risk": "Competitive intelligence leakage or contract misuse.",
        "recommended_action": "Use time-limited, password-protected secure sharing links with download controls.",
    },
}


class AnalyzeRequest(BaseModel):
    intended_for_sharing: bool = False


@router.post("/api/advisor/analyze/{scan_id}")
def analyze_scan_risk(
    scan_id: int,
    req: AnalyzeRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    scan = db.query(ScanResult).filter(ScanResult.scan_id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan result not found.")
    doc = db.query(Document).filter(Document.document_id == scan.document_id).first()
    doc = verify_document_access(doc, current_user, db, get_client_ip(request))

    detections = db.query(DetectedData).filter(DetectedData.scan_id == scan_id).all()
    latest_masked = (
        db.query(MaskedDocument)
        .filter(MaskedDocument.scan_id == scan_id)
        .order_by(MaskedDocument.created_at.desc())
        .first()
    )
    is_masked = bool(latest_masked and latest_masked.verification_passed)

    # Group verified scan findings by category
    cat_groups: Dict[str, List[DetectedData]] = {}
    for d in detections:
        cat_groups.setdefault(d.data_category, []).append(d)

    explanations = []
    for cat, items in cat_groups.items():
        kb = CATEGORY_ADVISORY_KNOWLEDGE.get(
            cat,
            {
                "why_sensitive": "Matches custom organization sensitivity rule configured by Administrator.",
                "exposure_risk": "Potential leakage of restricted organizational or personal attribute.",
                "recommended_action": "Mask this attribute before sharing externally.",
            },
        )
        explanations.append(
            {
                "category": cat,
                "count": len(items),
                "entity_types": sorted({i.entity_type for i in items}),
                "avg_confidence": round(sum(i.confidence for i in items) / len(items), 2),
                "sensitivity_level": items[0].sensitivity_level,
                "why_sensitive": kb["why_sensitive"],
                "exposure_risk": kb["exposure_risk"],
                "recommended_action": kb["recommended_action"],
            }
        )

    # Grounded summary (never invents numeric score)
    if scan.total_detected == 0:
        summary = (
            f"Verified Scan #{scan.scan_id} detected 0 sensitive items (Risk Score: {scan.risk_score}/100, {scan.risk_level}). "
            "AI Advisory: Review the document visually once more before sharing, as automated scanners cannot guarantee 100% absence of unstructured secrets."
        )
    elif is_masked:
        summary = (
            f"Document '{doc.file_name}' has {scan.total_detected} detected sensitive item(s) (Original Risk: {scan.risk_level}, {scan.risk_score}/100) "
            "and HAS ALREADY BEEN MASKED with verified zero-leak output. Share only the protected masked PDF version."
        )
    else:
        cats_str = ", ".join(cat_groups.keys())
        share_note = " Because you intend to share this externally, immediate redaction is strongly advised." if req.intended_for_sharing else ""
        summary = (
            f"Document '{doc.file_name}' is classified as {scan.risk_level} risk ({scan.risk_score}/100) based on {scan.total_detected} verified detection(s) "
            f"across {cats_str}.{share_note} Mask high-sensitivity identifiers before sharing with external parties."
        )

    actions = []
    if not is_masked and scan.total_detected > 0:
        actions.append({"id": "mask", "label": "Mask Selected Sensitive Information", "priority": "Critical"})
    if req.intended_for_sharing or scan.risk_level in {"High", "Critical"}:
        actions.append({"id": "share", "label": "Use Password-Protected Secure Sharing", "priority": "High"})
    actions.append({"id": "compare", "label": "Compare Original vs Protected Version", "priority": "Medium"})
    actions.append({"id": "review", "label": "Verify & Re-scan Protected Output", "priority": "Medium"})

    rec = AiRiskRecommendation(
        organization_id=current_user.organization_id,
        document_id=doc.document_id,
        scan_id=scan.scan_id,
        risk_score=scan.risk_score,
        risk_level=scan.risk_level,
        intended_for_sharing=req.intended_for_sharing,
        summary=summary,
        category_explanations_json=json.dumps(explanations),
        recommended_actions_json=json.dumps(actions),
    )
    db.add(rec)
    db.commit()
    db.refresh(rec)

    record_audit(
        db=db,
        action="AI_RISK_ADVISOR_ANALYZED",
        user_id=current_user.user_id,
        organization_id=current_user.organization_id,
        document_id=doc.document_id,
        ip_address=get_client_ip(request),
        details=f"Generated grounded advisory #{rec.rec_id} for scan #{scan.scan_id}",
    )

    return {
        "rec_id": rec.rec_id,
        "document_id": doc.document_id,
        "file_name": doc.file_name,
        "scan_id": scan.scan_id,
        "verified_risk_score": scan.risk_score,
        "verified_risk_level": scan.risk_level,
        "is_masked": is_masked,
        "intended_for_sharing": req.intended_for_sharing,
        "ai_recommendation_summary": summary,
        "category_explanations": explanations,
        "recommended_actions": actions,
        "created_at": rec.created_at.isoformat(),
    }


@router.get("/api/advisor/dashboard")
def get_advisor_dashboard(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    org_id = current_user.organization_id
    docs = db.query(Document).filter(Document.organization_id == org_id).all()
    doc_map = {d.document_id: d for d in docs}
    doc_ids = list(doc_map.keys())

    scans = db.query(ScanResult).filter(ScanResult.document_id.in_(doc_ids)).all() if doc_ids else []
    latest_scan_by_doc = {}
    for s in sorted(scans, key=lambda x: x.scanned_at):
        latest_scan_by_doc[s.document_id] = s

    masked_doc_ids = {
        m.document_id
        for m in (db.query(MaskedDocument).filter(MaskedDocument.document_id.in_(doc_ids), MaskedDocument.verification_passed == True).all() if doc_ids else [])
    }

    high_risk = sum(1 for s in latest_scan_by_doc.values() if s.risk_level == "High")
    critical_risk = sum(1 for s in latest_scan_by_doc.values() if s.risk_level == "Critical")
    requires_protection = sum(
        1 for doc_id, s in latest_scan_by_doc.items()
        if doc_id not in masked_doc_ids and (s.total_detected > 0 or s.risk_level in {"Medium", "High", "Critical"})
    )

    cat_counts: Dict[str, int] = {}
    for s in latest_scan_by_doc.values():
        for k, v in json.loads(s.category_breakdown or "{}").items():
            cat_counts[k] = cat_counts.get(k, 0) + v

    history = (
        db.query(AiRiskRecommendation)
        .filter(AiRiskRecommendation.organization_id == org_id)
        .order_by(AiRiskRecommendation.created_at.desc())
        .limit(20)
        .all()
    )

    return {
        "metrics": {
            "total_analyzed": len(latest_scan_by_doc),
            "high_risk_documents": high_risk,
            "critical_risk_documents": critical_risk,
            "requires_protection": requires_protection,
            "successfully_protected": len(masked_doc_ids),
        },
        "top_categories": sorted(
            [{"category": k, "count": v} for k, v in cat_counts.items()],
            key=lambda x: x["count"],
            reverse=True,
        ),
        "history": [
            {
                "rec_id": h.rec_id,
                "document_id": h.document_id,
                "file_name": doc_map[h.document_id].file_name if h.document_id in doc_map else "Document",
                "scan_id": h.scan_id,
                "risk_score": h.risk_score,
                "risk_level": h.risk_level,
                "intended_for_sharing": h.intended_for_sharing,
                "summary": h.summary,
                "category_explanations": json.loads(h.category_explanations_json or "[]"),
                "recommended_actions": json.loads(h.recommended_actions_json or "[]"),
                "created_at": h.created_at.isoformat(),
            }
            for h in history
        ],
    }
