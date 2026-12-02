"""Generate synthetic Malaysian SME test documents (no real personal data)."""
from pathlib import Path
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas

OUT_DIR = Path(__file__).resolve().parent


def create_sample_customer_pdf(filename: str = "customer_record_sample.pdf"):
    path = OUT_DIR / filename
    c = canvas.Canvas(str(path), pagesize=A4)
    w, h = A4
    y = h - 60

    c.setFont("Helvetica-Bold", 16)
    c.drawString(50, y, "AMANAH SME SOLUTIONS SDN BHD")
    y -= 20
    c.setFont("Helvetica", 10)
    c.drawString(50, y, "CONFIDENTIAL CUSTOMER ONBOARDING & PAYROLL RECORD (SYNTHETIC SAMPLE)")
    y -= 35

    lines = [
        "Nama: Ahmad bin Razali",
        "No. IC: 900101-02-1234",
        "Passport No: A12345678",
        "Telefon: 012-3456789",
        "Email: ahmad.razali@contohmail.my",
        "Alamat: No. 18, Jalan Harmoni 3, Taman Maju Jaya, 43000 Kajang, Selangor",
        "",
        "Maklumat Kewangan & Pekerjaan:",
        "Maybank: 112233445566",
        "Gaji: RM 6,850.00",
        "KWSP No: 19283746",
        "Staff ID: EMP-2048",
        "SSM: 202301012345",
    ]
    c.setFont("Helvetica", 11)
    for line in lines:
        c.drawString(50, y, line)
        y -= 20

    c.save()
    return path


if __name__ == "__main__":
    p = create_sample_customer_pdf()
    print(f"Created {p}")
