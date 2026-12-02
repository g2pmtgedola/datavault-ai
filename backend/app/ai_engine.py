import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from app.ocr_engine import ExtractedPage
from app.security import hmac_entity


@dataclass
class DetectedEntity:
    data_category: str
    entity_type: str
    raw_value: str  # Kept in-memory only; NEVER persisted to DB
    masked_value: str
    entity_hash: str
    confidence: float
    sensitivity_level: str
    page_number: int
    detection_method: str
    bbox: List[float] = field(default_factory=list)


# Malaysian MyKad birth-state codes (JPN)
_VALID_MY_STATE_CODES = {
    "01", "02", "03", "04", "05", "06", "07", "08", "09", "10",
    "11", "12", "13", "14", "15", "16",
    "21", "22", "23", "24", "25", "26", "27", "28", "29", "30",
    "31", "32", "33", "34", "35", "36", "37", "38", "39", "40",
    "41", "42", "43", "44", "45", "46", "47", "48", "49", "50",
    "51", "52", "53", "54", "55", "56", "57", "58", "59",
    "60", "61", "62", "63", "64", "65", "66", "67", "68",
    "71", "72", "74", "75", "76", "77", "78", "79",
    "82", "83", "84", "85", "86", "87", "88", "89", "90",
    "91", "92", "93", "98", "99",
}

_MY_STATES = (
    "Selangor|Kuala Lumpur|WP Kuala Lumpur|Johor|Pulau Pinang|Penang|Perak|Kedah|"
    "Kelantan|Terengganu|Pahang|Negeri Sembilan|Melaka|Sabah|Sarawak|Putrajaya|Labuan|Perlis"
)


def _luhn_valid(digits: str) -> bool:
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    rev = digits[::-1]
    for i, ch in enumerate(rev):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _validate_mykad(ic: str) -> float:
    """Validate Malaysian IC YYMMDD-PB-#### date & JPN state code; return confidence."""
    digits = re.sub(r"\D", "", ic)
    if len(digits) != 12:
        return 0.0
    mm = int(digits[2:4])
    dd = int(digits[4:6])
    pb = digits[6:8]
    if not (1 <= mm <= 12 and 1 <= dd <= 31):
        return 0.0
    if pb in _VALID_MY_STATE_CODES:
        return 0.98
    return 0.82


def mask_preview_value(entity_type: str, raw: str) -> str:
    val = raw.strip()
    if entity_type == "IC Number":
        digits = re.sub(r"\D", "", val)
        if len(digits) == 12:
            return f"******-**-{digits[-4:]}"
        return "******-**-****"
    if entity_type == "Email":
        parts = val.split("@")
        if len(parts) == 2:
            local = parts[0]
            prefix = local[:2] if len(local) >= 2 else local[:1]
            return f"{prefix}***@{parts[1]}"
        return "***@***"
    if entity_type == "Phone":
        if len(val) >= 6:
            return f"{val[:3]}***{val[-4:]}"
        return "***-****"
    if entity_type in {"Credit/Debit Card", "Bank Account"}:
        digits = re.sub(r"\D", "", val)
        if len(digits) >= 4:
            return f"****-****-{digits[-4:]}"
        return "****-****"
    if entity_type == "Address":
        return "[ADDRESS DETECTED]"
    if entity_type == "Person Name":
        tokens = val.split()
        if tokens:
            first = tokens[0][:2] + "***"
            return " ".join([first] + ["***" for _ in tokens[1:]])
        return "[NAME DETECTED]"
    if entity_type == "Salary":
        return "RM ***,***"
    if len(val) > 4:
        return f"{val[:2]}***{val[-2:]}"
    return "[REDACTED]"


def scan_pages_for_sensitive_data(
    pages: List[ExtractedPage],
    custom_attributes: Optional[List[dict]] = None,
) -> Tuple[List[DetectedEntity], dict]:
    """
    AI Component 2 & 3:
    Combines Regex+Validation, Contextual NER, and Sensitivity Classification,
    then computes the weighted Risk Score using the Blueprint Section 7.3 formula.
    """
    detections: List[DetectedEntity] = []
    seen_keys = set()

    def add_detection(
        category: str,
        etype: str,
        raw: str,
        conf: float,
        sensitivity: str,
        page_num: int,
        method: str,
    ):
        cleaned = re.sub(r"\s+", " ", raw).strip(" \t\r\n,;:")
        if len(cleaned) < 3:
            return
        dedup_key = (page_num, etype, cleaned.lower())
        if dedup_key in seen_keys:
            return
        seen_keys.add(dedup_key)
        detections.append(
            DetectedEntity(
                data_category=category,
                entity_type=etype,
                raw_value=cleaned,
                masked_value=mask_preview_value(etype, cleaned),
                entity_hash=hmac_entity(cleaned),
                confidence=round(min(conf, 0.99), 2),
                sensitivity_level=sensitivity,
                page_number=page_num,
                detection_method=method,
            )
        )

    # Compiled patterns
    ic_hyphen_re = re.compile(r"\b(\d{6}-\d{2}-\d{4})\b")
    ic_context_re = re.compile(r"(?:IC|MyKad|NRIC|Kad Pengenalan|No\.?\s*K/P)\s*[:#\-]?\s*(\d{12})\b", re.IGNORECASE)
    ic_standalone_re = re.compile(r"(?<!\d)(\d{12})(?!\d)")
    passport_re = re.compile(r"(?:Passport|Pasport)\s*(?:No\.?|Number)?\s*[:#\-]?\s*([A-Z]\d{7,8}|[A-Z0-9]{7,10})\b", re.IGNORECASE)
    email_re = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
    phone_re = re.compile(
        r"(?<!\d)(?:\+?60[-\s]?1\d|01\d)[-\s]?\d{3,4}[-\s]?\d{4}(?!\d)"
        r"|(?<!\d)(?:\+?60[-\s]?[3-9]|0[3-9])[-\s]?\d{3,4}[-\s]?\d{3,4}(?!\d)"
    )
    card_re = re.compile(r"\b(?:\d{4}[-\s]?){3}\d{4}\b")
    bank_re = re.compile(
        r"(?:Maybank|CIMB|Public\s*Bank|RHB|Hong\s*Leong|AmBank|Bank\s*Islam|Bank\s*Rakyat|BSN|OCBC|UOB|HSBC|Account\s*No\.?|No\.?\s*Akaun|Akaun\s*Bank)\s*[:#\-]?\s*(\d{10,16})\b",
        re.IGNORECASE,
    )
    salary_re = re.compile(
        r"(?:Gaji|Salary|Basic\s*Pay|Net\s*Pay|Pendapatan|Gross\s*Pay)\s*[:\-]?\s*(RM\s?[\d,]+(?:\.\d{2})?)",
        re.IGNORECASE,
    )
    epf_re = re.compile(r"(?:KWSP|EPF|SOCSO|PERKESO)\s*(?:No\.?|Number)?\s*[:#\-]?\s*(\d{7,12})\b", re.IGNORECASE)
    emp_id_re = re.compile(r"(?:Staff\s*ID|Employee\s*ID|No\.?\s*Pekerja)\s*[:#\-]?\s*([A-Z0-9\-]{4,14})\b", re.IGNORECASE)
    ssm_re = re.compile(r"(?:SSM|Company\s*No\.?|No\.?\s*Syarikat)\s*[:#\-]?\s*(\d{12}|\d{6,7}-[A-Z])\b", re.IGNORECASE)

    # Contextual NER for Malaysian names (labeled + bin/binti/a/l/a/p + certificate phrases)
    name_label_re = re.compile(
        r"(?:Nama(?:\s*Penuh)?|Name|Full\s*Name|Pelanggan|Customer|Pemohon|Applicant|Pekerja|Employee|Dengan\s+ini\s+diperakui\s+bahawa)\s*[:\-]\s*([A-Z][a-zA-Z'@.\-]+(?:\s+(?:bin|binti|bte|a/l|a/p|anak|[A-Z][a-zA-Z'@.\-]+)){1,6})",
        re.IGNORECASE,
    )
    name_connector_re = re.compile(
        r"\b([A-Z][A-Za-z'@.\-]+(?:\s+[A-Z][A-Za-z'@.\-]+){0,3}\s+(?:BIN|BINTI|BTE|A/L|A/P)\s+[A-Z][A-Za-z'@.\-]+(?:\s+[A-Z][A-Za-z'@.\-]+){0,3})\b"
    )
    # Contextual NER for Malaysian addresses
    address_label_re = re.compile(
        r"(?:Alamat(?:\s*Kediaman|\s*Rumah)?|Address|Residential\s*Address)\s*[:\-]\s*([^\n]{12,140}(?:\n[^\n]{5,80}\d{5}[^\n]{0,40})?)",
        re.IGNORECASE,
    )
    address_struct_re = re.compile(
        rf"\b(?:No\.?\s*\d+[A-Za-z]?|Lot\s*\d+),?\s+(?:Jalan|Jln|Lorong|Persiaran|Taman|Kg\.?|Kampung)\s+[^\n]{{5,90}}?\b\d{{5}}\b[^\n]{{0,40}}(?:{_MY_STATES})?",
        re.IGNORECASE,
    )

    for page in pages:
        text = page.text or ""
        pnum = page.page_number

        # 1. Personal Identity
        for m in ic_hyphen_re.finditer(text):
            conf = _validate_mykad(m.group(1))
            if conf > 0:
                add_detection("Personal Identity", "IC Number", m.group(1), conf, "High", pnum, "Regex+JPN-Validation")

        for m in ic_context_re.finditer(text):
            conf = _validate_mykad(m.group(1))
            if conf > 0:
                add_detection("Personal Identity", "IC Number", m.group(1), conf, "High", pnum, "Context-NER+Validation")

        for m in ic_standalone_re.finditer(text):
            digits = m.group(1)
            # Avoid matching 12-digit SSM numbers starting with 201x/202x unless valid MyKad date+state
            conf = _validate_mykad(digits)
            if conf >= 0.90:
                add_detection("Personal Identity", "IC Number", digits, 0.94, "High", pnum, "MyKad-12D+JPN-Check")

        for m in passport_re.finditer(text):
            add_detection("Personal Identity", "Passport", m.group(1), 0.91, "High", pnum, "Context-NER+Pattern")

        for m in name_label_re.finditer(text):
            candidate = m.group(1).strip()
            # Filter out obvious non-name words
            if len(candidate.split()) >= 2 and not any(k in candidate.lower() for k in ("sdn bhd", "enterprise", "berhad")):
                add_detection("Personal Identity", "Person Name", candidate, 0.89, "High", pnum, "Contextual-NER")

        for m in name_connector_re.finditer(text):
            candidate = m.group(1).strip()
            if len(candidate.split()) >= 3 and not any(k in candidate.lower() for k in ("sdn bhd", "enterprise", "berhad")):
                add_detection("Personal Identity", "Person Name", candidate, 0.90, "High", pnum, "MY-Name-NER")

        # 2. Contact Information
        for m in email_re.finditer(text):
            add_detection("Contact Information", "Email", m.group(0), 0.97, "Medium", pnum, "Regex+RFC-Validation")

        for m in phone_re.finditer(text):
            add_detection("Contact Information", "Phone", m.group(0), 0.94, "Medium", pnum, "Regex+MY-Prefix")

        # 3. Residential Information
        for m in address_label_re.finditer(text):
            add_detection("Residential Information", "Address", m.group(1), 0.92, "High", pnum, "Contextual-NER")

        for m in address_struct_re.finditer(text):
            add_detection("Residential Information", "Address", m.group(0), 0.90, "High", pnum, "NER+Postcode-Geo")

        # 4. Financial Information
        for m in card_re.finditer(text):
            digits = re.sub(r"\D", "", m.group(0))
            if _luhn_valid(digits):
                add_detection("Financial Information", "Credit/Debit Card", m.group(0), 0.97, "Critical", pnum, "Regex+Luhn-Check")

        for m in bank_re.finditer(text):
            add_detection("Financial Information", "Bank Account", m.group(1), 0.93, "Critical", pnum, "Context-NER+Pattern")

        # 5. Employment Information
        for m in salary_re.finditer(text):
            add_detection("Employment Information", "Salary", m.group(1), 0.91, "High", pnum, "Context-Classifier")

        for m in epf_re.finditer(text):
            add_detection("Employment Information", "EPF/SOCSO ID", m.group(1), 0.92, "High", pnum, "Context-NER+Pattern")

        for m in emp_id_re.finditer(text):
            add_detection("Employment Information", "Employee ID", m.group(1), 0.88, "High", pnum, "Context-NER")

        # 6. Business Information
        for m in ssm_re.finditer(text):
            add_detection("Business Information", "SSM Registration", m.group(1), 0.90, "High", pnum, "Context-Classifier")

        # 7. Admin-Defined Custom Masking Attributes
        if custom_attributes:
            for attr in custom_attributes:
                if not attr.get("is_active", True):
                    continue
                attr_name = attr.get("attribute_name", "Custom Attribute")
                cat = attr.get("data_category", "Custom Attribute")
                ptype = attr.get("pattern_type", "regex")
                pval = (attr.get("pattern_value") or "").strip()
                sens = attr.get("sensitivity_level", "High")
                if not pval:
                    continue
                try:
                    if ptype == "keyword":
                        kw_re = re.compile(re.escape(pval), re.IGNORECASE)
                        for m in kw_re.finditer(text):
                            add_detection(cat, attr_name, m.group(0), 0.95, sens, pnum, "Admin-Keyword-Rule")
                    else:
                        cust_re = re.compile(pval, re.IGNORECASE)
                        for m in cust_re.finditer(text):
                            val = m.group(1) if m.groups() else m.group(0)
                            add_detection(cat, attr_name, val, 0.95, sens, pnum, "Admin-Regex-Rule")
                except re.error:
                    continue

    risk_report = compute_risk_score(detections)
    return detections, risk_report


def compute_risk_score(detections: List[DetectedEntity]) -> dict:
    """
    Blueprint Section 7.3 Risk Assessment Engine:
    RiskScore = (Σ Wi × Si / Σ Wi) × 100
    Weights: IC/Passport=30, Financial=30, Residential Address=20, Phone=10, Email=10.
    Si is category presence/intensity score between 0.0 and 1.0.
    """
    weights = {
        "ic_passport": 30.0,
        "financial": 30.0,
        "residential": 20.0,
        "phone": 10.0,
        "email": 10.0,
    }

    counts = {k: 0 for k in weights}
    category_counts: Dict[str, int] = {}

    for d in detections:
        category_counts[d.data_category] = category_counts.get(d.data_category, 0) + 1
        if d.entity_type in {"IC Number", "Passport", "Person Name"}:
            counts["ic_passport"] += 1
        elif d.data_category in {"Financial Information", "Employment Information"}:
            counts["financial"] += 1
        elif d.data_category == "Residential Information":
            counts["residential"] += 1
        elif d.entity_type == "Phone":
            counts["phone"] += 1
        elif d.entity_type == "Email":
            counts["email"] += 1

    # Si = 0 if absent, 0.85 for 1st occurrence, 1.0 for 2+ occurrences
    s_values = {}
    for k, c in counts.items():
        if c == 0:
            s_values[k] = 0.0
        elif c == 1:
            s_values[k] = 0.85
        else:
            s_values[k] = 1.0

    total_w = sum(weights.values())
    weighted_sum = sum(weights[k] * s_values[k] for k in weights)
    score = int(round((weighted_sum / total_w) * 100))
    score = max(0, min(100, score))

    if score >= 80:
        level = "Critical"
    elif score >= 60:
        level = "High"
    elif score >= 30:
        level = "Medium"
    else:
        level = "Low"

    return {
        "risk_score": score,
        "risk_level": level,
        "total_detected": len(detections),
        "category_breakdown": category_counts,
    }
