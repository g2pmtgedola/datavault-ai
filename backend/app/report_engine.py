import io
import json
from datetime import datetime, timezone

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


def generate_privacy_report_pdf(
    doc_name: str,
    org_name: str,
    scan_id: int,
    risk_score: int,
    risk_level: str,
    ocr_engine: str,
    detections: list,
) -> bytes:
    """Generate a professional Privacy Scan Report PDF (Blueprint Enhancement 11.1)."""
    buf = io.BytesIO()
    pdf = SimpleDocTemplate(buf, pagesize=A4, rightMargin=36, leftMargin=36, topMargin=40, bottomMargin=36)
    styles = getSampleStyleSheet()
    elements = []

    elements.append(Paragraph("<b>DATAVAULT AI — PRIVACY SCAN REPORT</b>", styles["Title"]))
    elements.append(Paragraph("Before You Share, Scan with DATAVAULT AI.", styles["Normal"]))
    elements.append(Spacer(1, 14))

    meta_data = [
        ["Organization", org_name],
        ["Document Name", doc_name],
        ["Scan ID", f"#{scan_id}"],
        ["Generated At (UTC)", datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")],
        ["OCR / Extraction Engine", ocr_engine],
        ["Privacy Risk Score", f"{risk_score}/100 ({risk_level})"],
        ["Total Sensitive Entities", str(len(detections))],
    ]
    meta_table = Table(meta_data, colWidths=[160, 340])
    meta_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#F1F5F9")),
                ("TEXTCOLOR", (0, 0), (-1, -1), colors.HexColor("#0F172A")),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("PADDING", (0, 0), (-1, -1), 7),
            ]
        )
    )
    elements.append(meta_table)
    elements.append(Spacer(1, 18))
    elements.append(Paragraph("<b>Detected Sensitive Information (Masked Preview)</b>", styles["Heading2"]))
    elements.append(Spacer(1, 6))

    rows = [["#", "Category", "Type", "Masked Preview", "Sensitivity", "Conf.", "Page"]]
    for idx, d in enumerate(detections, start=1):
        rows.append(
            [
                str(idx),
                d.data_category,
                d.entity_type,
                d.masked_value,
                d.sensitivity_level,
                f"{int(d.confidence * 100)}%",
                str(d.page_number),
            ]
        )
    if len(rows) == 1:
        rows.append(["-", "No sensitive items detected", "-", "-", "-", "-", "-"])

    det_table = Table(rows, colWidths=[24, 110, 82, 130, 62, 42, 36])
    det_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F3D5E")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    elements.append(det_table)
    elements.append(Spacer(1, 16))
    elements.append(
        Paragraph(
            "<i>Disclaimer: DATAVAULT AI is a privacy risk support tool aligned with Malaysia PDPA 2010 (Act 709) & 2024 awareness. "
            "Original unmasked values are never stored in plain text in the database.</i>",
            styles["Normal"],
        )
    )

    pdf.build(elements)
    return buf.getvalue()
