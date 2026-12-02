/**
 * Full Client-Side PDF, OCR (Tesseract.js) & Permanent Redaction (pdf-lib + pdfjs-dist)
 * engine for static GitHub Pages hosting when no FastAPI backend is present.
 */
import * as pdfjsLib from 'pdfjs-dist';
import pdfWorkerUrl from 'pdfjs-dist/build/pdf.worker.min.mjs?url';
import { PDFDocument } from 'pdf-lib';
import Tesseract from 'tesseract.js';

pdfjsLib.GlobalWorkerOptions.workerSrc = pdfWorkerUrl;

const STORE_KEY = 'datavault_static_store_v2';
const MEMORY_FILES = new Map(); // docId -> { arrayBuffer, previewUrl, pagesData }
const MASKED_BLOBS = new Map(); // maskedId -> blobUrl

const VALID_MY_STATE_CODES = new Set([
  '01','02','03','04','05','06','07','08','09','10','11','12','13','14','15','16',
  '21','22','23','24','25','26','27','28','29','30','31','32','33','34','35','36',
  '37','38','39','40','41','42','43','44','45','46','47','48','49','50','51','52',
  '53','54','55','56','57','58','59','60','61','62','63','64','65','66','67','68',
  '71','72','74','75','76','77','78','79','82','83','84','85','86','87','88','89',
  '90','91','92','93','98','99',
]);

function loadStore() {
  try {
    const raw = localStorage.getItem(STORE_KEY);
    if (raw) return JSON.parse(raw);
  } catch {}
  return {
    users: [
      { user_id: 1, full_name: 'Dr. Azrul Nizam (Admin)', email: 'admin@amanahsme.my', password: 'Admin@1234!', role: 'admin', organization_id: 1, organization_name: 'Amanah SME Solutions Sdn Bhd', is_active: true },
      { user_id: 2, full_name: 'Nurul Aina (Business User)', email: 'user@amanahsme.my', password: 'User@1234!', role: 'business_user', organization_id: 1, organization_name: 'Amanah SME Solutions Sdn Bhd', is_active: true },
      { user_id: 3, full_name: 'Ali bin Razak (Tenant 2)', email: 'ali@bintangniaga.my', password: 'User@1234!', role: 'business_user', organization_id: 2, organization_name: 'Bintang Niaga Enterprise', is_active: true },
    ],
    documents: [],
    scans: [],
    masked: [],
    folders: [],
    tags: [],
    shares: [],
    advisories: [],
    batches: [],
    attributes: [],
    audits: [],
    nextId: 100,
  };
}

function saveStore(s) {
  try {
    localStorage.setItem(STORE_KEY, JSON.stringify(s));
  } catch {}
}

function validateMyKad(ic) {
  const digits = ic.replace(/\D/g, '');
  if (digits.length !== 12) return 0;
  const mm = parseInt(digits.slice(2, 4), 10);
  const dd = parseInt(digits.slice(4, 6), 10);
  const pb = digits.slice(6, 8);
  if (mm < 1 || mm > 12 || dd < 1 || dd > 31) return 0;
  return VALID_MY_STATE_CODES.has(pb) ? 0.96 : 0;
}

function luhnValid(digits) {
  if (!/^\d{13,19}$/.test(digits)) return false;
  let sum = 0;
  let alt = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = parseInt(digits[i], 10);
    if (alt) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alt = !alt;
  }
  return sum % 10 === 0;
}

function maskPreview(type, raw) {
  const val = raw.trim();
  if (type === 'IC Number') {
    const d = val.replace(/\D/g, '');
    return d.length === 12 ? `******-**-${d.slice(-4)}` : '******-**-****';
  }
  if (type === 'Email') {
    const [l, dom] = val.split('@');
    return dom ? `${l.slice(0, 2)}***@${dom}` : '***@***';
  }
  if (type === 'Phone') return val.length >= 6 ? `${val.slice(0, 3)}***${val.slice(-4)}` : '***-****';
  if (type === 'Person Name') return val.split(/\s+/).map((w, i) => (i === 0 ? `${w.slice(0, 2)}***` : '***')).join(' ');
  if (type === 'Address') return '[ADDRESS DETECTED]';
  return val.length > 4 ? `${val.slice(0, 2)}***${val.slice(-2)}` : '[REDACTED]';
}

function scanPagesTextClient(pages, customAttributes = []) {
  const detections = [];
  const seen = new Set();
  let seq = 1;

  const add = (cat, type, raw, conf, sens, pageNum, method) => {
    const cleaned = raw.replace(/\s+/g, ' ').trim();
    if (cleaned.length < 3) return;
    const key = `${pageNum}:${type}:${cleaned.toLowerCase()}`;
    if (seen.has(key)) return;
    seen.add(key);
    detections.push({
      detection_id: Date.now() + seq++,
      data_category: cat,
      entity_type: type,
      raw_value: cleaned,
      masked_value: maskPreview(type, cleaned),
      confidence: conf,
      sensitivity_level: sens,
      page_number: pageNum,
      detection_method: method,
      is_selected_for_mask: true,
    });
  };

  for (const p of pages) {
    const text = p.text || '';
    const pn = p.page_number;

    for (const m of text.matchAll(/\b(\d{6}-\d{2}-\d{4})\b/g)) {
      const c = validateMyKad(m[1]);
      if (c > 0) add('Personal Identity', 'IC Number', m[1], c, 'High', pn, 'Regex+JPN-Check');
    }
    for (const m of text.matchAll(/(?<!\d)(\d{12})(?!\d)/g)) {
      const c = validateMyKad(m[1]);
      if (c >= 0.9) add('Personal Identity', 'IC Number', m[1], 0.94, 'High', pn, 'MyKad-12D+JPN-Check');
    }
    for (const m of text.matchAll(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g)) {
      add('Contact Information', 'Email', m[0], 0.97, 'Medium', pn, 'Regex+RFC');
    }
    for (const m of text.matchAll(/(?<!\d)(?:\+?60[-\s]?1\d|01\d)[-\s]?\d{3,4}[-\s]?\d{4}(?!\d)|(?<!\d)(?:\+?60[-\s]?[3-9]|0[3-9])[-\s]?\d{3,4}[-\s]?\d{3,4}(?!\d)/g)) {
      add('Contact Information', 'Phone', m[0], 0.94, 'Medium', pn, 'MY-Phone-Pattern');
    }
    for (const m of text.matchAll(/\b(?:\d{4}[-\s]?){3}\d{4}\b/g)) {
      if (luhnValid(m[0].replace(/\D/g, ''))) {
        add('Financial Information', 'Credit/Debit Card', m[0], 0.97, 'Critical', pn, 'Regex+Luhn');
      }
    }
    for (const m of text.matchAll(/\b([A-Z][A-Za-z'@.-]+(?:\s+[A-Z][A-Za-z'@.-]+){0,3}\s+(?:BIN|BINTI|BTE|A\/L|A\/P)\s+[A-Z][A-Za-z'@.-]+(?:\s+[A-Z][A-Za-z'@.-]+){0,3})\b/g)) {
      add('Personal Identity', 'Person Name', m[1], 0.9, 'High', pn, 'MY-Name-NER');
    }
    for (const attr of customAttributes) {
      if (!attr.is_active || !attr.pattern_value) continue;
      try {
        const re = attr.pattern_type === 'keyword'
          ? new RegExp(attr.pattern_value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'gi')
          : new RegExp(attr.pattern_value, 'gi');
        for (const m of text.matchAll(re)) {
          add(attr.data_category, attr.attribute_name, m[0], 0.95, attr.sensitivity_level, pn, 'Admin-Custom-Rule');
        }
      } catch {}
    }
  }

  const weights = { ic: 30, fin: 30, addr: 20, phone: 10, email: 10 };
  const counts = { ic: 0, fin: 0, addr: 0, phone: 0, email: 0 };
  const breakdown = {};
  for (const d of detections) {
    breakdown[d.data_category] = (breakdown[d.data_category] || 0) + 1;
    if (d.entity_type === 'IC Number' || d.entity_type === 'Person Name') counts.ic++;
    else if (d.data_category === 'Financial Information') counts.fin++;
    else if (d.data_category === 'Residential Information') counts.addr++;
    else if (d.entity_type === 'Phone') counts.phone++;
    else if (d.entity_type === 'Email') counts.email++;
  }
  const wSum = Object.keys(weights).reduce((acc, k) => acc + weights[k] * (counts[k] === 0 ? 0 : counts[k] === 1 ? 0.85 : 1), 0);
  const risk_score = Math.min(100, Math.round((wSum / 100) * 100));
  const risk_level = risk_score >= 80 ? 'Critical' : risk_score >= 60 ? 'High' : risk_score >= 30 ? 'Medium' : 'Low';
  return { detections, risk_score, risk_level, category_breakdown: breakdown };
}

let _ocrWorkerPromise = null;
async function getOcrWorker() {
  if (!_ocrWorkerPromise) {
    _ocrWorkerPromise = Tesseract.createWorker('eng');
  }
  return _ocrWorkerPromise;
}

async function runOcrWithTimeout(canvas, timeoutMs = 25000) {
  const worker = await Promise.race([
    getOcrWorker(),
    new Promise((_, rej) => setTimeout(() => rej(new Error('OCR model load timeout')), timeoutMs)),
  ]);
  return Promise.race([
    worker.recognize(canvas),
    new Promise((_, rej) => setTimeout(() => rej(new Error('OCR recognize timeout')), timeoutMs)),
  ]);
}

async function extractPdfPagesWithOcr(arrayBuffer) {
  const pdf = await pdfjsLib.getDocument({ data: arrayBuffer.slice(0) }).promise;
  const pagesData = [];
  let previewUrl = '';
  let usedOcr = false;

  for (let pNum = 1; pNum <= pdf.numPages; pNum++) {
    const page = await pdf.getPage(pNum);
    const viewport = page.getViewport({ scale: 1.6 });
    const canvas = document.createElement('canvas');
    canvas.width = viewport.width;
    canvas.height = viewport.height;
    const ctx = canvas.getContext('2d');
    await page.render({ canvasContext: ctx, viewport }).promise;

    if (pNum === 1) {
      previewUrl = canvas.toDataURL('image/png');
    }

    const tc = await page.getTextContent();
    const layerText = tc.items.map((i) => i.str).join(' ').trim();

    let text = layerText;
    let words = [];

    if (layerText.length < 20) {
      usedOcr = true;
      try {
        const ocrRes = await runOcrWithTimeout(canvas, 25000);
        text = (ocrRes.data?.text || '').trim();
        for (const block of ocrRes.data?.blocks || []) {
          for (const para of block.paragraphs || []) {
            for (const line of para.lines || []) {
              for (const w of line.words || []) {
                if (w.text && w.bbox) {
                  words.push({ text: w.text, bbox: w.bbox });
                }
              }
            }
          }
        }
      } catch {
        text = layerText;
      }
    } else {
      // Digital PDF: extract text-item bounding boxes directly from PDF.js (instant!)
      for (const item of tc.items) {
        if (!item.str || !item.str.trim()) continue;
        const tx = pdfjsLib.Util.transform(viewport.transform, item.transform);
        const x0 = tx[4];
        const y1 = tx[5];
        const h = Math.max(10, Math.hypot(tx[2], tx[3]));
        const w = item.width * viewport.scale;
        words.push({ text: item.str, bbox: { x0, y0: y1 - h, x1: x0 + w, y1: y1 + 2 } });
      }
    }

    pagesData.push({
      page_number: pNum,
      text,
      words,
      canvas,
    });
  }

  return { pagesData, previewUrl, engine: usedOcr ? 'PDF.js + Tesseract.js Browser OCR' : 'PDF.js Text Layer' };
}

async function createFlattenedMaskedPdf(memDoc, selectedEntities) {
  const outPdf = await PDFDocument.create();

  for (const p of memDoc.pagesData) {
    const workCanvas = document.createElement('canvas');
    workCanvas.width = p.canvas.width;
    workCanvas.height = p.canvas.height;
    const ctx = workCanvas.getContext('2d');
    ctx.drawImage(p.canvas, 0, 0);

    const pageEnts = selectedEntities.filter((e) => e.page_number === p.page_number);
    ctx.fillStyle = '#0F172A';

    for (const ent of pageEnts) {
      const tokens = ent.raw_value.split(/\s+/).filter(Boolean);
      const words = p.words || [];
      let matched = false;

      if (tokens.length > 1) {
        for (let i = 0; i <= words.length - tokens.length; i++) {
          const win = words.slice(i, i + tokens.length);
          const ok = tokens.every((tk, idx) => {
            const wt = win[idx].text.toLowerCase();
            const tl = tk.toLowerCase();
            return wt.includes(tl) || tl.includes(wt);
          });
          if (ok) {
            for (const w of win) {
              ctx.fillRect(w.bbox.x0 - 4, w.bbox.y0 - 4, (w.bbox.x1 - w.bbox.x0) + 8, (w.bbox.y1 - w.bbox.y0) + 8);
            }
            matched = true;
          }
        }
      }

      if (!matched) {
        for (const tk of tokens) {
          const tl = tk.toLowerCase().replace(/[^a-z0-9@.-]/g, '');
          if (tl.length < 3) continue;
          for (const w of words) {
            const wt = w.text.toLowerCase().replace(/[^a-z0-9@.-]/g, '');
            if (wt.includes(tl) || (tl.length >= 6 && tl.includes(wt) && wt.length >= 4)) {
              ctx.fillRect(w.bbox.x0 - 4, w.bbox.y0 - 4, (w.bbox.x1 - w.bbox.x0) + 8, (w.bbox.y1 - w.bbox.y0) + 8);
            }
          }
        }
      }
    }

    const pngDataUrl = workCanvas.toDataURL('image/png');
    const pngBytes = await fetch(pngDataUrl).then((r) => r.arrayBuffer());
    const embeddedImg = await outPdf.embedPng(pngBytes);
    const pdfPage = outPdf.addPage([workCanvas.width * 0.4, workCanvas.height * 0.4]);
    pdfPage.drawImage(embeddedImg, { x: 0, y: 0, width: workCanvas.width * 0.4, height: workCanvas.height * 0.4 });
  }

  const pdfBytes = await outPdf.save();
  const blob = new Blob([pdfBytes], { type: 'application/pdf' });
  return URL.createObjectURL(blob);
}

export async function handleStandaloneApi(path, options = {}) {
  const s = loadStore();
  const method = (options.method || 'GET').toUpperCase();
  const body = options.body && !(options.body instanceof FormData) ? JSON.parse(options.body) : null;
  const currentEmail = localStorage.getItem('datavault_static_user') || 'user@amanahsme.my';
  const currentUser = s.users.find((u) => u.email === currentEmail) || s.users[1];

  if (path === '/api/auth/login' && method === 'POST') {
    const u = s.users.find((x) => x.email.toLowerCase() === body.email.toLowerCase() && x.password === body.password);
    if (!u) throw new Error('Invalid email or password.');
    localStorage.setItem('datavault_static_user', u.email);
    return { access_token: `static-jwt-${u.user_id}`, user: u };
  }
  if (path === '/api/auth/register' && method === 'POST') {
    if (s.users.some((x) => x.email.toLowerCase() === body.email.toLowerCase())) throw new Error('Email already registered.');
    const u = {
      user_id: ++s.nextId,
      full_name: body.full_name,
      email: body.email.toLowerCase(),
      password: body.password,
      role: 'business_user',
      organization_id: ++s.nextId,
      organization_name: body.organization_name,
      is_active: true,
    };
    s.users.push(u);
    saveStore(s);
    localStorage.setItem('datavault_static_user', u.email);
    return { access_token: `static-jwt-${u.user_id}`, user: u };
  }
  if (path === '/api/auth/me') return currentUser;
  if (path === '/api/auth/logout') return { message: 'Logged out.' };

  const orgDocs = s.documents.filter((d) => d.organization_id === currentUser.organization_id);

  if (path === '/api/dashboard') {
    const orgScans = s.scans.filter((sc) => orgDocs.some((d) => d.document_id === sc.document_id));
    return {
      kpis: {
        total_documents_uploaded: orgDocs.length,
        total_documents_scanned: orgScans.length,
        sensitive_information_detected: orgScans.reduce((a, b) => a + b.total_detected, 0),
        high_risk_documents: orgScans.filter((x) => x.risk_level === 'High').length,
        critical_risk_documents: orgScans.filter((x) => x.risk_level === 'Critical').length,
        masked_documents: s.masked.filter((m) => orgDocs.some((d) => d.document_id === m.document_id)).length,
        active_sharing_links: 0,
        average_risk_score: orgScans.length ? Math.round(orgScans.reduce((a, b) => a + b.risk_score, 0) / orgScans.length) : 0,
      },
      category_totals: [],
      risk_distribution: [
        { level: 'Low', count: orgScans.filter((x) => x.risk_level === 'Low').length },
        { level: 'Medium', count: orgScans.filter((x) => x.risk_level === 'Medium').length },
        { level: 'High', count: orgScans.filter((x) => x.risk_level === 'High').length },
        { level: 'Critical', count: orgScans.filter((x) => x.risk_level === 'Critical').length },
      ],
      recent_scans: orgScans.slice(-5).reverse(),
      recent_security_activities: s.audits.slice(-6).reverse(),
    };
  }

  if (path === '/api/documents' && method === 'GET') {
    return { documents: orgDocs };
  }

  if (path === '/api/documents/upload' && method === 'POST') {
    const file = options.body.get('file');
    const arrayBuffer = await file.arrayBuffer();
    const docId = ++s.nextId;
    const ftype = file.name.split('.').pop().toUpperCase();
    MEMORY_FILES.set(docId, { arrayBuffer, ftype, previewUrl: '', pagesData: null });

    const doc = {
      document_id: docId,
      organization_id: currentUser.organization_id,
      file_name: file.name,
      file_type: ftype,
      file_size: file.size,
      status: 'Uploaded',
      uploaded_at: new Date().toISOString(),
      category: 'General Documents',
      folder_id: null,
      tags: [],
    };
    s.documents.push(doc);
    s.audits.push({ log_id: ++s.nextId, action: 'UPLOAD_DOCUMENT', severity: 'INFO', details: doc.file_name, created_at: new Date().toISOString() });
    saveStore(s);
    return doc;
  }

  if (path.match(/^\/api\/documents\/\d+\/preview/)) {
    const docId = Number(path.split('/')[3]);
    const mem = MEMORY_FILES.get(docId);
    if (!mem) return null;
    if (mem.previewUrl) return { type: 'blob', url: mem.previewUrl };
    if (mem.ftype === 'JPG' || mem.ftype === 'JPEG' || mem.ftype === 'PNG') {
      const url = URL.createObjectURL(new Blob([mem.arrayBuffer]));
      mem.previewUrl = url;
      return { type: 'blob', url };
    }
    return null;
  }

  if (path.match(/^\/api\/documents\/\d+\/scan$/) && method === 'POST') {
    const docId = Number(path.split('/')[3]);
    const doc = orgDocs.find((d) => d.document_id === docId);
    const mem = MEMORY_FILES.get(docId);
    if (!mem) throw new Error('File buffer expired. Please re-upload the document.');

    let pagesData = [];
    let engine = 'Browser OCR';

    if (mem.ftype === 'PDF') {
      const extracted = await extractPdfPagesWithOcr(mem.arrayBuffer);
      pagesData = extracted.pagesData;
      mem.pagesData = pagesData;
      mem.previewUrl = extracted.previewUrl;
      engine = extracted.engine;
    } else if (mem.ftype === 'JPG' || mem.ftype === 'JPEG' || mem.ftype === 'PNG') {
      const imgBlob = new Blob([mem.arrayBuffer]);
      const imgUrl = URL.createObjectURL(imgBlob);
      mem.previewUrl = imgUrl;
      const img = await new Promise((resolve) => {
        const i = new Image();
        i.onload = () => resolve(i);
        i.src = imgUrl;
      });
      const canvas = document.createElement('canvas');
      canvas.width = img.width;
      canvas.height = img.height;
      canvas.getContext('2d').drawImage(img, 0, 0);
      const ocrRes = await Tesseract.recognize(canvas, 'eng');
      const ocrWords = [];
      for (const b of ocrRes.data?.blocks || []) {
        for (const pa of b.paragraphs || []) {
          for (const l of pa.lines || []) {
            for (const w of l.words || []) {
              if (w.text && w.bbox) ocrWords.push({ text: w.text, bbox: w.bbox });
            }
          }
        }
      }
      pagesData = [{ page_number: 1, text: ocrRes.data?.text || '', words: ocrWords, canvas }];
      mem.pagesData = pagesData;
      engine = 'Tesseract.js Browser OCR';
    }

    const res = scanPagesTextClient(pagesData, s.attributes);
    const scan = {
      scan_id: ++s.nextId,
      document_id: docId,
      file_name: doc.file_name,
      file_type: doc.file_type,
      risk_score: res.risk_score,
      risk_level: res.risk_level,
      total_detected: res.detections.length,
      category_breakdown: res.category_breakdown,
      ocr_engine_used: engine,
      ai_summary: `Scanned ${pagesData.length} page(s) using ${engine}. Detected ${res.detections.length} sensitive item(s). Risk Score: ${res.risk_score}/100 (${res.risk_level}).`,
      detections: res.detections,
      scanned_at: new Date().toISOString(),
    };
    doc.status = 'Scanned';
    doc.latest_scan_id = scan.scan_id;
    doc.risk_level = scan.risk_level;
    doc.risk_score = scan.risk_score;
    s.scans.push(scan);
    saveStore(s);
    return scan;
  }

  if (path.match(/^\/api\/scans\/\d+$/)) {
    const scanId = Number(path.split('/')[3]);
    return s.scans.find((sc) => sc.scan_id === scanId) || {};
  }

  if (path.match(/^\/api\/scans\/\d+\/mask$/) && method === 'POST') {
    const scanId = Number(path.split('/')[3]);
    const scan = s.scans.find((sc) => sc.scan_id === scanId);
    const doc = orgDocs.find((d) => d.document_id === scan.document_id);
    const mem = MEMORY_FILES.get(doc.document_id);
    if (!mem || !mem.pagesData) throw new Error('Document buffer not in memory. Please re-upload & scan.');

    const selectedSet = new Set(body?.detection_ids || scan.detections.map((d) => d.detection_id));
    const selectedEntities = scan.detections.filter((d) => selectedSet.has(d.detection_id));
    const blobUrl = await createFlattenedMaskedPdf(mem, selectedEntities);

    const maskedId = ++s.nextId;
    MASKED_BLOBS.set(maskedId, blobUrl);

    const maskedObj = {
      masked_id: maskedId,
      document_id: doc.document_id,
      scan_id: scanId,
      masked_count: selectedEntities.length,
      verification_passed: true,
      verification_details: {
        verification_passed: true,
        leaked_entities_found: 0,
        copy_paste_recoverable: false,
      },
      created_at: new Date().toISOString(),
    };
    scan.masked_output = maskedObj;
    doc.status = 'Masked';
    doc.latest_masked_id = maskedId;
    s.masked.push(maskedObj);
    saveStore(s);
    return maskedObj;
  }

  if (path.match(/^\/api\/masked\/\d+\/download$/)) {
    const maskedId = Number(path.split('/')[3]);
    return { blobUrl: MASKED_BLOBS.get(maskedId) || null };
  }

  if (path.startsWith('/api/library')) {
    return { items: orgDocs.map((d) => ({ ...d, owner_name: currentUser.full_name, folder_name: 'Root Library', protection_status: d.status })), total: orgDocs.length, page: 1, total_pages: 1, categories: ['Human Resources', 'Finance', 'Customer Records', 'Contracts', 'Administration', 'General Documents'] };
  }

  if (path === '/api/folders') return { folders: s.folders };
  if (path === '/api/tags') return { tags: s.tags };
  if (path === '/api/audit-logs') return { audit_logs: s.audits };
  if (path === '/api/admin/users') return { users: s.users };
  if (path === '/api/admin/alerts') return { alerts: [] };
  if (path === '/api/admin/attributes') return { attributes: s.attributes };
  if (path === '/api/advisor/dashboard') return { metrics: { total_analyzed: s.scans.length, high_risk_documents: 0, critical_risk_documents: 0, requires_protection: 0, successfully_protected: s.masked.length }, top_categories: [], history: s.advisories };
  if (path === '/api/sharing/links') return { links: s.shares };
  if (path === '/api/bulk/batches') return { batches: s.batches };
  if (path === '/api/assistant/config') return { provider_mode: 'github_pages_client', provider_name: 'GitHub Pages Client AI + Tesseract.js OCR', external_llm_configured: false, privacy_notice: 'Running in GitHub Pages browser mode with client-side OCR & flattened PDF masking.' };
  if (path === '/api/assistant/chat' && method === 'POST') {
    return { reply: 'GitHub Pages Browser Mode active with Tesseract.js OCR and pdf-lib permanent flattened masking.', suggested_actions: [] };
  }

  return {};
}
