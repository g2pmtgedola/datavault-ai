/**
 * Client-side standalone fallback for static hosting (e.g., GitHub Pages)
 * when no FastAPI backend is reachable. Local & server deployments always use FastAPI.
 */

const STORE_KEY = 'datavault_static_store_v1';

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
  localStorage.setItem(STORE_KEY, JSON.stringify(s));
}

function scanTextClient(text) {
  const detections = [];
  let idCounter = 1;
  const add = (cat, type, raw, conf, sens) => {
    detections.push({
      detection_id: Date.now() + idCounter++,
      data_category: cat,
      entity_type: type,
      masked_value: raw.length > 4 ? `${raw.slice(0, 2)}***${raw.slice(-4)}` : '[REDACTED]',
      confidence: conf,
      sensitivity_level: sens,
      page_number: 1,
      detection_method: 'Client-AI-Engine',
      is_selected_for_mask: true,
    });
  };

  (text.match(/\b\d{6}-\d{2}-\d{4}\b|\b\d{12}\b/g) || []).forEach((m) => add('Personal Identity', 'IC Number', m, 0.94, 'High'));
  (text.match(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g) || []).forEach((m) => add('Contact Information', 'Email', m, 0.97, 'Medium'));
  (text.match(/(?:\+?60|0)1\d[-\s]?\d{3,4}[-\s]?\d{4}/g) || []).forEach((m) => add('Contact Information', 'Phone', m, 0.93, 'Medium'));
  (text.match(/\b(?:\d{4}[-\s]?){3}\d{4}\b/g) || []).forEach((m) => add('Financial Information', 'Card/Account', m, 0.95, 'Critical'));

  const score = Math.min(100, detections.length * 22);
  const level = score >= 80 ? 'Critical' : score >= 60 ? 'High' : score >= 30 ? 'Medium' : 'Low';
  return { detections, risk_score: score, risk_level: level };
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
    const dataUrl = await new Promise((resolve) => {
      const reader = new FileReader();
      reader.onload = () => resolve(reader.result);
      reader.onerror = () => resolve('');
      reader.readAsDataURL(file);
    });
    const rawText = file.type.startsWith('text/') ? await file.text().catch(() => '') : '';
    const doc = {
      document_id: ++s.nextId,
      organization_id: currentUser.organization_id,
      file_name: file.name,
      file_type: file.name.split('.').pop().toUpperCase(),
      file_size: file.size,
      status: 'Uploaded',
      uploaded_at: new Date().toISOString(),
      raw_text: rawText,
      data_url: dataUrl,
      category: 'General Documents',
      folder_id: null,
      tags: [],
    };
    s.documents.push(doc);
    s.audits.push({ log_id: ++s.nextId, action: 'UPLOAD_DOCUMENT', severity: 'INFO', details: doc.file_name, created_at: new Date().toISOString() });
    try { saveStore(s); } catch {}
    return doc;
  }

  if (path.match(/^\/api\/documents\/\d+\/preview/)) {
    const docId = Number(path.split('/')[3]);
    const doc = orgDocs.find((d) => d.document_id === docId);
    if (!doc || !doc.data_url) return null;
    if (doc.file_type === 'PDF') {
      return { type: 'pdf_iframe', url: doc.data_url };
    }
    return { type: 'blob', url: doc.data_url };
  }

  if (path.match(/^\/api\/documents\/\d+\/scan$/) && method === 'POST') {
    const docId = Number(path.split('/')[3]);
    const doc = orgDocs.find((d) => d.document_id === docId);
    const res = scanTextClient(doc?.raw_text || '');
    const scan = {
      scan_id: ++s.nextId,
      document_id: docId,
      file_name: doc.file_name,
      file_type: doc.file_type,
      risk_score: res.risk_score,
      risk_level: res.risk_level,
      total_detected: res.detections.length,
      ocr_engine_used: 'GitHub Pages Client AI',
      ai_summary: `Detected ${res.detections.length} item(s), Risk ${res.risk_score}/100 (${res.risk_level}).`,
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

  if (path.startsWith('/api/library')) {
    return { items: orgDocs.map((d) => ({ ...d, owner_name: currentUser.full_name, folder_name: 'Root Library', protection_status: d.status })), total: orgDocs.length, page: 1, total_pages: 1, categories: ['Human Resources', 'Finance', 'Customer Records', 'Contracts', 'Administration', 'General Documents'] };
  }

  if (path === '/api/folders') return { folders: s.folders };
  if (path === '/api/tags') return { tags: s.tags };
  if (path === '/api/audit-logs') return { audit_logs: s.audits };
  if (path === '/api/admin/users') return { users: s.users };
  if (path === '/api/admin/alerts') return { alerts: [] };
  if (path === '/api/admin/attributes') return { attributes: s.attributes };
  if (path === '/api/advisor/dashboard') return { metrics: { total_analyzed: s.scans.length, high_risk_documents: 0, critical_risk_documents: 0, requires_protection: 0, successfully_protected: 0 }, top_categories: [], history: s.advisories };
  if (path === '/api/sharing/links') return { links: s.shares };
  if (path === '/api/bulk/batches') return { batches: s.batches };
  if (path === '/api/assistant/config') return { provider_mode: 'github_pages_client', provider_name: 'GitHub Pages Client AI Mode', external_llm_configured: false, privacy_notice: 'Running in GitHub Pages static mode.' };
  if (path === '/api/assistant/chat' && method === 'POST') {
    return { reply: 'GitHub Pages Static Mode active. For full server-side AES-256-GCM encryption & PyMuPDF permanent redaction, run the FastAPI backend locally or on Render Free Tier.', suggested_actions: [] };
  }

  return {};
}
