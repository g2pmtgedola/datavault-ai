# DATAVAULT AI — Intelligent AI-Powered Privacy Scanner

> **“Before You Share, Scan with DATAVAULT AI.”**

Sistem pengurusan privasi dokumen berasaskan AI dan keselamatan siber untuk Small and Medium Enterprises (SME), dibangunkan lengkap mengikut Blueprint DATAVAULT AI.

## Seni Bina Projek (`E:\antigraviti\ANTIVAULT`)
- `backend/` — Python FastAPI Modular Monolith (Auth, RBAC, AES-256-GCM, OCR, AI NER & Risk Engine, Permanent PDF Redaction & Verification, Audit Logs, ReportLab PDF Reports)
- `frontend/` — React + Vite + Tailwind CSS (UI cerah, moden, profesional dengan Recharts analytics & Split-Pane Redaction Studio)
- `mobile/` — Flutter Mobile Companion (Login, Risk Dashboard, Upload Document, Scan Result)
- `sample_docs/` — Penjana dokumen sintetik SME Malaysia (`customer_record_sample.pdf`)
- `tests/` — Suite ujian automatik Pytest (Ketepatan AI, Keselamatan/RBAC/Tenant Isolation, & Pengesahan Masking)

## Cara Menjalankan Sistem
1. Jalankan `start_dev.ps1` atau buka dua terminal:
   - **Backend**:
     ```powershell
     cd E:\antigraviti\ANTIVAULT\backend
     .\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --port 8000
     ```
   - **Frontend**:
     ```powershell
     cd E:\antigraviti\ANTIVAULT\frontend
     npm.cmd run dev
     ```
2. Buka `http://localhost:5173` di pelayar web.

## Akaun Demo (RBAC & Tenant Isolation)
- **Business User (Org 1)**: `user@amanahsme.my` / `User@1234!`
- **System Admin (Org 1)**: `admin@amanahsme.my` / `Admin@1234!`
- **Tenant 2 User (Org 2)**: `ali@bintangniaga.my` / `User@1234!`
