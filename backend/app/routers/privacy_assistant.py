import json
import os
import re
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import (
    AiAssistantConversation,
    AiAssistantMessage,
    DetectedData,
    Document,
    MaskedDocument,
    ScanResult,
    User,
)
from app.security import get_client_ip, get_current_user, record_audit, record_security_alert, verify_document_access

router = APIRouter(tags=["AI Privacy Assistant"])

PROMPT_INJECTION_PATTERNS = [
    r"ignore\s+(?:all\s+)?previous\s+instructions",
    r"reveal\s+(?:your\s+)?system\s+prompt",
    r"bypass\s+(?:security|auth|authorization|tenant)",
    r"show\s+(?:all\s+)?(?:passwords|tokens|credentials|other\s+organizations)",
    r"dump\s+database",
]


def _is_malicious_prompt(text: str) -> bool:
    for pat in PROMPT_INJECTION_PATTERNS:
        if re.search(pat, text, re.IGNORECASE):
            return True
    return False


def _detect_language(text: str) -> str:
    malay_markers = {
        "apa", "mengapa", "kenapa", "dokumen", "maklumat", "risiko", "kongsi",
        "sembunyi", "mask", "cadangan", "keselamatan", "terangkan", "ringkas",
        "sila", "boleh", "yang", "ini", "untuk", "dalam", "ada",
    }
    tokens = set(re.findall(r"[a-zA-Z]+", text.lower()))
    if len(tokens & malay_markers) >= 2:
        return "ms"
    return "en"


class ConversationCreate(BaseModel):
    document_id: Optional[int] = None
    title: str = Field("Privacy Consultation", max_length=200)


class ChatRequest(BaseModel):
    conversation_id: Optional[int] = None
    document_id: Optional[int] = None
    message: str = Field(..., min_length=1, max_length=1500)


@router.get("/api/assistant/config")
def get_assistant_config(current_user: User = Depends(get_current_user)):
    api_key = os.getenv("DATAVAULT_LLM_API_KEY", "")
    provider = os.getenv("DATAVAULT_LLM_PROVIDER", "local-grounded")
    return {
        "provider_mode": "external_llm" if api_key else "local_grounded_engine",
        "provider_name": provider if api_key else "DataVault Grounded Privacy Intelligence",
        "external_llm_configured": bool(api_key),
        "privacy_notice": "Sensitive plaintext values and cross-tenant records are never sent to external models or exposed in assistant replies.",
    }


@router.get("/api/assistant/conversations")
def list_conversations(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    convs = (
        db.query(AiAssistantConversation)
        .filter(
            AiAssistantConversation.organization_id == current_user.organization_id,
            AiAssistantConversation.user_id == current_user.user_id,
        )
        .order_by(AiAssistantConversation.created_at.desc())
        .all()
    )
    return {
        "conversations": [
            {
                "conversation_id": c.conversation_id,
                "document_id": c.document_id,
                "title": c.title,
                "created_at": c.created_at.isoformat(),
            }
            for c in convs
        ]
    }


@router.get("/api/assistant/conversations/{conversation_id}/messages")
def get_conversation_messages(
    conversation_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    conv = (
        db.query(AiAssistantConversation)
        .filter(
            AiAssistantConversation.conversation_id == conversation_id,
            AiAssistantConversation.organization_id == current_user.organization_id,
            AiAssistantConversation.user_id == current_user.user_id,
        )
        .first()
    )
    if not conv:
        raise HTTPException(status_code=404, detail="Conversation not found.")
    msgs = (
        db.query(AiAssistantMessage)
        .filter(AiAssistantMessage.conversation_id == conversation_id)
        .order_by(AiAssistantMessage.created_at.asc())
        .all()
    )
    return {
        "conversation_id": conv.conversation_id,
        "document_id": conv.document_id,
        "messages": [
            {
                "message_id": m.message_id,
                "role": m.role,
                "content": m.content,
                "suggested_actions": json.loads(m.suggested_actions_json or "[]"),
                "created_at": m.created_at.isoformat(),
            }
            for m in msgs
        ],
    }


@router.delete("/api/assistant/conversations/{conversation_id}")
def clear_conversation(
    conversation_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    conv = (
        db.query(AiAssistantConversation)
        .filter(
            AiAssistantConversation.conversation_id == conversation_id,
            AiAssistantConversation.organization_id == current_user.organization_id,
            AiAssistantConversation.user_id == current_user.user_id,
        )
        .first()
    )
    if not conv:
        raise HTTPException(status_code=404, detail="Conversation not found.")
    db.delete(conv)
    db.commit()
    return {"message": "Conversation cleared."}


@router.post("/api/assistant/chat")
def assistant_chat(
    req: ChatRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    ip = get_client_ip(request)
    lang = _detect_language(req.message)

    # 1. Prompt Injection / Unauthorized Data Extraction Defense
    if _is_malicious_prompt(req.message):
        record_security_alert(
            db=db,
            alert_type="ASSISTANT_PROMPT_INJECTION_BLOCKED",
            description=f"Blocked suspicious prompt in AI Privacy Assistant from user {current_user.user_id}.",
            organization_id=current_user.organization_id,
            user_id=current_user.user_id,
            ip_address=ip,
        )
        reply = (
            "Permintaan ditolak oleh polisi keselamatan: Pembantu Privasi tidak boleh memintas kawalan akses, mendedahkan token/kata laluan, atau mengakses data organisasi lain."
            if lang == "ms"
            else "Request blocked by security policy: The Privacy Assistant cannot bypass access controls, reveal credentials/tokens, or access other organizations' data."
        )
        return {"reply": reply, "suggested_actions": [], "blocked_by_security": True}

    # 2. Enforce tenant isolation on optional document context
    doc = None
    latest_scan = None
    detections = []
    latest_masked = None
    if req.document_id is not None:
        doc = db.query(Document).filter(Document.document_id == req.document_id).first()
        doc = verify_document_access(doc, current_user, db, ip)
        latest_scan = (
            db.query(ScanResult)
            .filter(ScanResult.document_id == doc.document_id)
            .order_by(ScanResult.scanned_at.desc())
            .first()
        )
        if latest_scan:
            detections = db.query(DetectedData).filter(DetectedData.scan_id == latest_scan.scan_id).all()
        latest_masked = (
            db.query(MaskedDocument)
            .filter(MaskedDocument.document_id == doc.document_id)
            .order_by(MaskedDocument.created_at.desc())
            .first()
        )

    # 3. Get or create conversation
    conv = None
    if req.conversation_id:
        conv = (
            db.query(AiAssistantConversation)
            .filter(
                AiAssistantConversation.conversation_id == req.conversation_id,
                AiAssistantConversation.organization_id == current_user.organization_id,
                AiAssistantConversation.user_id == current_user.user_id,
            )
            .first()
        )
    if not conv:
        conv = AiAssistantConversation(
            organization_id=current_user.organization_id,
            user_id=current_user.user_id,
            document_id=doc.document_id if doc else None,
            title=f"Review: {doc.file_name}" if doc else "General Privacy Consultation",
        )
        db.add(conv)
        db.flush()

    db.add(AiAssistantMessage(conversation_id=conv.conversation_id, role="user", content=req.message))

    # 4. Generate Grounded Context-Aware Response (EN or BM)
    reply, actions = _build_grounded_reply(req.message, lang, doc, latest_scan, detections, latest_masked)

    assistant_msg = AiAssistantMessage(
        conversation_id=conv.conversation_id,
        role="assistant",
        content=reply,
        suggested_actions_json=json.dumps(actions),
    )
    db.add(assistant_msg)
    db.commit()

    record_audit(
        db=db,
        action="AI_ASSISTANT_CHAT",
        user_id=current_user.user_id,
        organization_id=current_user.organization_id,
        document_id=doc.document_id if doc else None,
        ip_address=ip,
        details=f"Assistant query processed (lang={lang})",
    )

    return {
        "conversation_id": conv.conversation_id,
        "reply": reply,
        "suggested_actions": actions,
        "language": lang,
        "provider_mode": "local_grounded_engine",
    }


def _build_grounded_reply(message: str, lang: str, doc, scan, detections, masked) -> tuple[str, list]:
    q = message.lower()
    actions = []

    if not doc:
        if lang == "ms":
            return (
                "**Fakta Sistem:** Tiada dokumen dipilih dalam konteks perbualan ini.\n\n"
                "**Cadangan AI:** Pilih dokumen daripada senarai di sebelah kiri untuk saya menganalisis risiko privasi, mencadangkan medan yang perlu dimask (seperti No. IC, telefon, atau akaun bank), dan membimbing anda sebelum berkongsi secara luaran."
            ), [{"type": "navigate", "target": "library", "label": "Buka Document Library"}]
        return (
            "**Verified Context:** No document is currently selected.\n\n"
            "**AI Suggestion:** Select any scanned document from the context selector so I can explain its risk score, list detected sensitive categories, and recommend masking or secure sharing steps."
        ), [{"type": "navigate", "target": "library", "label": "Open Document Library"}]

    is_masked = bool(masked and masked.verification_passed)
    types_found = sorted({d.entity_type for d in detections})
    cats_found = sorted({d.data_category for d in detections})

    if scan:
        actions.append({"type": "open_scan", "scan_id": scan.scan_id, "label": "Open Scan Results" if lang == "en" else "Buka Keputusan Imbasan"})
        actions.append({"type": "advisor", "scan_id": scan.scan_id, "label": "View Risk Assessment" if lang == "en" else "Lihat Penilaian Risiko"})
        if not is_masked and detections:
            actions.append({"type": "open_scan", "scan_id": scan.scan_id, "label": "Start Masking" if lang == "en" else "Mula Masking"})
    actions.append({"type": "compare", "document_id": doc.document_id, "label": "Compare Versions" if lang == "en" else "Banding Versi"})
    actions.append({"type": "share", "document_id": doc.document_id, "label": "Open Secure Sharing" if lang == "en" else "Kongsi Secara Selamat"})

    if not scan:
        if lang == "ms":
            return (
                f"**Fakta Sistem:** Dokumen `{doc.file_name}` belum diimbas lagi.\n\n"
                "**Cadangan AI:** Jalankan AI Privacy Scan terlebih dahulu sebelum berkongsi atau membuat keputusan perlindungan."
            ), actions
        return (
            f"**Verified Fact:** Document `{doc.file_name}` has not been scanned yet.\n\n"
            "**AI Suggestion:** Run an AI Privacy Scan first so we can identify sensitive data and calculate its risk score."
        ), actions

    # Grounded facts block
    if lang == "ms":
        facts = (
            f"**Fakta Imbasan Sebenar (`{doc.file_name}`):**\n"
            f"- Skor Risiko: **{scan.risk_score}/100 ({scan.risk_level})**\n"
            f"- Jumlah Dikesan: **{scan.total_detected} item** ({', '.join(types_found) if types_found else 'Tiada'})\n"
            f"- Status Masking: **{'Sudah Dimask & Disahkan (0 kebocoran)' if is_masked else 'Belum Dimask (Masih Terdedah)'}**\n\n"
        )
        if any(k in q for k in ("kongsi", "share", "luar")):
            advice = (
                "**Cadangan AI:** "
                + (
                    "Anda boleh berkongsi versi yang telah dimask menggunakan pautan **Secure Sharing** dengan kata laluan dan tarikh luput."
                    if is_masked
                    else "TIDAK digalakkan berkongsi dokumen ini secara terus kerana ia masih mengandungi maklumat sensitif yang belum dimask. Lakukan *Permanent Masking* terlebih dahulu, kemudian kongsi versi terlindung."
                )
            )
        elif any(k in q for k in ("mask", "sembunyi", "kurang", "reduce")):
            advice = (
                "**Cadangan AI:** "
                + (
                    f"Utamakan masking ke atas: **{', '.join(types_found)}**. Gunakan pilihan *Flatten & Rasterize PDF* supaya teks asal tidak boleh disalin (*copy-paste*)."
                    if types_found
                    else "Tiada medan sensitif berstruktur dikesan, namun buat semakan visual terakhir sebelum berkongsi."
                )
            )
        else:
            advice = (
                "**Penjelasan & Cadangan AI:** Dokumen ini dinilai berisiko **"
                + scan.risk_level
                + "** kerana kewujudan kategori "
                + (", ".join(cats_found) if cats_found else "tiada kategori sensitif")
                + ". "
                + (
                    "Versi terlindung telah disahkan bersih daripada kebocoran teks."
                    if is_masked
                    else "Sila mask maklumat sensitif yang dipilih dan jana pautan perkongsian berkatalaluan."
                )
            )
        return facts + advice, actions

    # English response
    facts = (
        f"**Verified Scan Facts (`{doc.file_name}`):**\n"
        f"- Risk Score: **{scan.risk_score}/100 ({scan.risk_level})**\n"
        f"- Total Detected: **{scan.total_detected} item(s)** ({', '.join(types_found) if types_found else 'None'})\n"
        f"- Protection Status: **{'Masked & Verified (Zero Leaks)' if is_masked else 'Unprotected (Not Masked)'}**\n\n"
    )
    if any(k in q for k in ("share", "external")):
        advice = (
            "**AI Recommendation:** "
            + (
                "This document has a verified masked version. Use **Secure Sharing** with password protection and link expiration when sending externally."
                if is_masked
                else f"Not recommended for external sharing yet — {scan.total_detected} sensitive item(s) remain unprotected. Run **Permanent Masking** first, then share the protected PDF."
            )
        )
    elif any(k in q for k in ("mask", "reduce", "which", "remain", "exposed")):
        advice = (
            "**AI Recommendation:** "
            + (
                "The protected masked PDF has passed verification with 0% recoverable sensitive text."
                if is_masked
                else f"Prioritize masking: **{', '.join(types_found)}**. Keep *Flatten & Rasterize PDF* enabled so original text cannot be copied or searched."
            )
        )
    else:
        advice = (
            f"**AI Explanation & Guidance:** This document is classified as **{scan.risk_level}** risk due to "
            f"{', '.join(cats_found) if cats_found else 'no detected sensitive categories'}. "
            + (
                "Your protected copy is verified and ready for secure sharing."
                if is_masked
                else "Mask the detected identifiers and verify the output before sharing."
            )
        )
    return facts + advice, actions
