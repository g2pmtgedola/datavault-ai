import io
import json
import os
import subprocess
import tempfile
from dataclasses import dataclass, field
from typing import List

import fitz  # PyMuPDF
from docx import Document as DocxDocument
from PIL import Image, ImageOps


@dataclass
class OcrWord:
    text: str
    x: float
    y: float
    w: float
    h: float


@dataclass
class ExtractedPage:
    page_number: int
    text: str
    ocr_used: bool
    engine_name: str
    words: List[OcrWord] = field(default_factory=list)
    ocr_image_width: int = 0
    ocr_image_height: int = 0


def _preprocess_image_for_ocr(image_bytes: bytes) -> tuple[bytes, int, int]:
    """
    Image preprocessing (Blueprint Section 7.1 & 14):
    Convert to grayscale, enhance contrast, and upscale small images for higher OCR accuracy.
    """
    img = Image.open(io.BytesIO(image_bytes))
    if img.mode not in ("RGB", "L"):
        img = img.convert("RGB")
    gray = ImageOps.grayscale(img)
    enhanced = ImageOps.autocontrast(gray, cutoff=1)

    w, h = enhanced.size
    if w < 1600:
        scale = max(2, int(1800 / max(w, 1)))
        enhanced = enhanced.resize((w * scale, h * scale), Image.Resampling.LANCZOS)

    out = io.BytesIO()
    enhanced.save(out, format="PNG")
    return out.getvalue(), enhanced.size[0], enhanced.size[1]


def _run_windows_ocr(image_bytes: bytes) -> tuple[str, List[OcrWord], int, int]:
    """
    Run OCR on image bytes:
    - On Windows: uses built-in WinRT OCR (Windows.Media.Ocr).
    - On Linux/Docker: uses `tesseract` CLI if installed.
    Returns (full_text, list_of_OcrWord, processed_width, processed_height).
    """
    processed, img_w, img_h = _preprocess_image_for_ocr(image_bytes)
    with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as img_tmp:
        img_tmp.write(processed)
        img_path = img_tmp.name

    if os.name != "nt":
        try:
            proc = subprocess.run(
                ["tesseract", img_path, "stdout", "--psm", "6"],
                capture_output=True,
                text=True,
                timeout=25,
            )
            return (proc.stdout or "").strip(), [], img_w, img_h
        except Exception:
            return "", [], img_w, img_h

    ps_script = f"""
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$null = [Windows.Storage.StorageFile, Windows.Storage, ContentType = WindowsRuntime]
$null = [Windows.Graphics.Imaging.BitmapDecoder, Windows.Graphics.Imaging, ContentType = WindowsRuntime]
$null = [Windows.Media.Ocr.OcrEngine, Windows.Foundation, ContentType = WindowsRuntime]

function Await($WinRtTask, $ResultType) {{
    $asTask = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {{
        $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'
    }})[0].MakeGenericMethod($ResultType)
    $netTask = $asTask.Invoke($null, @($WinRtTask))
    $netTask.Wait(-1) | Out-Null
    $netTask.Result
}}

$file = Await ([Windows.Storage.StorageFile]::GetFileFromPathAsync("{img_path}")) ([Windows.Storage.StorageFile])
$stream = Await ($file.OpenAsync([Windows.Storage.FileAccessMode]::Read)) ([Windows.Storage.Streams.IRandomAccessStream])
$decoder = Await ([Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($stream)) ([Windows.Graphics.Imaging.BitmapDecoder])
$bitmap = Await ($decoder.GetSoftwareBitmapAsync()) ([Windows.Graphics.Imaging.SoftwareBitmap])
$engine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromUserProfileLanguages()
if ($null -eq $engine) {{
    $lang = [Windows.Globalization.Language]::new("en-US")
    $engine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromLanguage($lang)
}}
if ($null -ne $engine) {{
    $result = Await ($engine.RecognizeAsync($bitmap)) ([Windows.Media.Ocr.OcrResult])
    $linesOut = @()
    $wordsOut = @()
    foreach ($line in $result.Lines) {{
        $linesOut += $line.Text
        foreach ($w in $line.Words) {{
            $r = $w.BoundingRect
            $wordsOut += [PSCustomObject]@{{
                text = $w.Text
                x = [Math]::Round($r.X, 1)
                y = [Math]::Round($r.Y, 1)
                w = [Math]::Round($r.Width, 1)
                h = [Math]::Round($r.Height, 1)
            }}
        }}
    }}
    $payload = [PSCustomObject]@{{
        text = ($linesOut -join "`n")
        words = $wordsOut
    }}
    Write-Output ($payload | ConvertTo-Json -Depth 4 -Compress)
}}
$stream.Dispose()
"""
    ps_path = None
    try:
        with tempfile.NamedTemporaryFile(suffix=".ps1", mode="w", encoding="utf-8", delete=False) as ps_tmp:
            ps_tmp.write(ps_script)
            ps_path = ps_tmp.name

        proc = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", ps_path],
            capture_output=True,
            text=True,
            timeout=30,
        )
        raw_out = (proc.stdout or "").strip()
        if not raw_out:
            return "", [], img_w, img_h
        data = json.loads(raw_out)
        words = [
            OcrWord(
                text=str(item.get("text", "")),
                x=float(item.get("x", 0)),
                y=float(item.get("y", 0)),
                w=float(item.get("w", 0)),
                h=float(item.get("h", 0)),
            )
            for item in (data.get("words") or [])
        ]
        return str(data.get("text", "")).strip(), words, img_w, img_h
    except Exception:
        return "", [], img_w, img_h
    finally:
        for p in (img_path, ps_path):
            if p and os.path.exists(p):
                try:
                    os.remove(p)
                except OSError:
                    pass


def extract_document_text(file_bytes: bytes, file_type: str) -> tuple[List[ExtractedPage], str]:
    """
    Extract text from PDF, DOCX, JPG, or PNG.
    Returns (list of ExtractedPage, primary_engine_label).
    """
    ft = file_type.upper()

    if ft == "PDF":
        pages: List[ExtractedPage] = []
        ocr_used_any = False
        doc = fitz.open(stream=file_bytes, filetype="pdf")
        try:
            for idx, page in enumerate(doc, start=1):
                text = page.get_text("text").strip()
                if len(text) >= 15:
                    pages.append(ExtractedPage(page_number=idx, text=text, ocr_used=False, engine_name="PyMuPDF Text Layer"))
                else:
                    # Scanned/image PDF page: render at 250 DPI and run OCR with word boxes
                    pix = page.get_pixmap(dpi=250)
                    ocr_text, ocr_words, img_w, img_h = _run_windows_ocr(pix.tobytes("png"))
                    ocr_used_any = True
                    pages.append(
                        ExtractedPage(
                            page_number=idx,
                            text=ocr_text,
                            ocr_used=True,
                            engine_name="PyMuPDF + Windows OCR" if ocr_text else "PyMuPDF (Image Page)",
                            words=ocr_words,
                            ocr_image_width=img_w,
                            ocr_image_height=img_h,
                        )
                    )
        finally:
            doc.close()
        engine = "PyMuPDF + Windows OCR" if ocr_used_any else "PyMuPDF Text Layer"
        return pages, engine

    if ft == "DOCX":
        docx = DocxDocument(io.BytesIO(file_bytes))
        chunks = [p.text.strip() for p in docx.paragraphs if p.text.strip()]
        for table in docx.tables:
            for row in table.rows:
                row_text = " | ".join(cell.text.strip() for cell in row.cells if cell.text.strip())
                if row_text:
                    chunks.append(row_text)
        full_text = "\n".join(chunks)
        return [ExtractedPage(page_number=1, text=full_text, ocr_used=False, engine_name="python-docx Parser")], "python-docx Parser"

    if ft in {"JPG", "JPEG", "PNG"}:
        ocr_text, ocr_words, img_w, img_h = _run_windows_ocr(file_bytes)
        return [
            ExtractedPage(
                page_number=1,
                text=ocr_text,
                ocr_used=True,
                engine_name="Pillow Preprocess + Windows OCR",
                words=ocr_words,
                ocr_image_width=img_w,
                ocr_image_height=img_h,
            )
        ], "Pillow Preprocess + Windows OCR"

    return [], "Unsupported"
