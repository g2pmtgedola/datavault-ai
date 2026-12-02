Write-Host "Starting DATAVAULT AI Backend (Port 8000) & Frontend (Port 5173)..." -ForegroundColor Cyan

Start-Process powershell -ArgumentList "-NoExit", "-Command", "Set-Location 'E:\antigraviti\ANTIVAULT\backend'; & '.\.venv\Scripts\python.exe' -m uvicorn app.main:app --reload --port 8000"
Start-Process powershell -ArgumentList "-NoExit", "-Command", "Set-Location 'E:\antigraviti\ANTIVAULT\frontend'; npm.cmd run dev"

Write-Host "Open http://localhost:5173 in your browser." -ForegroundColor Green
