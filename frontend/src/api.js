import { handleStandaloneApi } from './standaloneEngine';

const TOKEN_KEY = 'datavault_jwt_token';
const IS_GITHUB_PAGES = typeof window !== 'undefined' && window.location.hostname.endsWith('github.io');

export function getToken() {
  return localStorage.getItem(TOKEN_KEY);
}

export function setToken(token) {
  if (token) localStorage.setItem(TOKEN_KEY, token);
  else localStorage.removeItem(TOKEN_KEY);
}

async function request(path, options = {}) {
  if (IS_GITHUB_PAGES) {
    return handleStandaloneApi(path, options);
  }

  const token = getToken();
  const headers = { ...(options.headers || {}) };
  if (token) {
    headers['Authorization'] = `Bearer ${token}`;
  }
  if (!(options.body instanceof FormData) && !headers['Content-Type']) {
    headers['Content-Type'] = 'application/json';
  }

  const res = await fetch(path, { ...options, headers });
  if (res.status === 401) {
    setToken(null);
  }
  if (!res.ok) {
    let message = `Request failed (${res.status})`;
    try {
      const err = await res.json();
      message = err.detail || message;
    } catch {
      // ignore json parse error
    }
    throw new Error(message);
  }
  const ct = res.headers.get('content-type') || '';
  if (ct.includes('application/json')) {
    return res.json();
  }
  return res;
}

export const api = {
  login: (email, password) =>
    request('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, password }),
    }),
  register: (payload) =>
    request('/api/auth/register', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  logout: () => request('/api/auth/logout', { method: 'POST' }),
  me: () => request('/api/auth/me'),
  dashboard: () => request('/api/dashboard'),
  listDocuments: () => request('/api/documents'),
  uploadDocument: (file) => {
    const fd = new FormData();
    fd.append('file', file);
    return request('/api/documents/upload', { method: 'POST', body: fd });
  },
  scanDocument: (docId) => request(`/api/documents/${docId}/scan`, { method: 'POST' }),
  getScan: (scanId) => request(`/api/scans/${scanId}`),
  maskScan: (scanId, detectionIds, flatten = true) =>
    request(`/api/scans/${scanId}/mask`, {
      method: 'POST',
      body: JSON.stringify({ detection_ids: detectionIds, flatten }),
    }),
  deleteDocument: (docId) => request(`/api/documents/${docId}`, { method: 'DELETE' }),
  getAuditLogs: () => request('/api/audit-logs'),
  getAdminUsers: () => request('/api/admin/users'),
  toggleAdminUser: (userId) => request(`/api/admin/users/${userId}/toggle`, { method: 'PATCH' }),
  getAdminAlerts: () => request('/api/admin/alerts'),
  getAdminAttributes: () => request('/api/admin/attributes'),
  createAdminAttribute: (payload) =>
    request('/api/admin/attributes', { method: 'POST', body: JSON.stringify(payload) }),
  toggleAdminAttribute: (attrId) => request(`/api/admin/attributes/${attrId}/toggle`, { method: 'PATCH' }),
  deleteAdminAttribute: (attrId) => request(`/api/admin/attributes/${attrId}`, { method: 'DELETE' }),

  // Module 1: Smart Document Management
  listFolders: () => request('/api/folders'),
  createFolder: (name) => request('/api/folders', { method: 'POST', body: JSON.stringify({ name }) }),
  renameFolder: (id, name) => request(`/api/folders/${id}`, { method: 'PATCH', body: JSON.stringify({ name }) }),
  deleteFolder: (id) => request(`/api/folders/${id}`, { method: 'DELETE' }),
  listTags: () => request('/api/tags'),
  createTag: (name, color = 'sky') => request('/api/tags', { method: 'POST', body: JSON.stringify({ name, color }) }),
  assignDocumentTags: (docId, tagIds) => request(`/api/documents/${docId}/tags`, { method: 'POST', body: JSON.stringify({ tag_ids: tagIds }) }),
  organizeDocument: (docId, payload) => request(`/api/documents/${docId}/organize`, { method: 'PATCH', body: JSON.stringify(payload) }),
  getLibrary: (params = {}) => {
    const qs = new URLSearchParams(Object.entries(params).filter(([, v]) => v !== undefined && v !== null && v !== ''));
    return request(`/api/library?${qs.toString()}`);
  },
  getDocumentDetails: (docId) => request(`/api/documents/${docId}/details`),

  // Module 2: AI Document Risk Advisor
  analyzeRiskAdvisor: (scanId, intendedForSharing = false) =>
    request(`/api/advisor/analyze/${scanId}`, { method: 'POST', body: JSON.stringify({ intended_for_sharing: intendedForSharing }) }),
  getAdvisorDashboard: () => request('/api/advisor/dashboard'),

  // Module 3: Secure Document Sharing
  sharingPreflight: (docId) => request(`/api/sharing/preflight/${docId}`),
  createShareLink: (payload) => request('/api/sharing/create', { method: 'POST', body: JSON.stringify(payload) }),
  listShareLinks: () => request('/api/sharing/links'),
  revokeShareLink: (shareId) => request(`/api/sharing/links/${shareId}/revoke`, { method: 'PATCH' }),
  publicShareMeta: (token) => request(`/api/public/share/${token}/meta`),
  publicShareVerify: (token, password) =>
    request(`/api/public/share/${token}/verify`, { method: 'POST', body: JSON.stringify({ password }) }),

  // Module 4: Bulk Document Scanner
  startBulkScan: (files) => {
    const fd = new FormData();
    files.forEach((f) => fd.append('files', f));
    return request('/api/bulk/scan', { method: 'POST', body: fd });
  },
  listBatches: () => request('/api/bulk/batches'),
  getBatchDetails: (batchId) => request(`/api/bulk/batches/${batchId}`),

  // Module 5: Document Version Comparison
  listVersions: (docId) => request(`/api/versions/${docId}`),
  uploadNewVersion: (docId, file) => {
    const fd = new FormData();
    fd.append('file', file);
    return request(`/api/versions/${docId}/upload`, { method: 'POST', body: fd });
  },
  compareVersions: (docId, leftId, rightId) =>
    request(`/api/versions/${docId}/compare?left_version_id=${leftId}&right_version_id=${rightId}`),

  // Module 6: AI Privacy Assistant
  getAssistantConfig: () => request('/api/assistant/config'),
  listConversations: () => request('/api/assistant/conversations'),
  getConversationMessages: (convId) => request(`/api/assistant/conversations/${convId}/messages`),
  clearConversation: (convId) => request(`/api/assistant/conversations/${convId}`, { method: 'DELETE' }),
  chatAssistant: (payload) => request('/api/assistant/chat', { method: 'POST', body: JSON.stringify(payload) }),
  fetchBlobUrl: async (path) => {
    if (IS_GITHUB_PAGES) {
      return handleStandaloneApi(path, { method: 'GET' });
    }
    const res = await request(path, { method: 'GET' });
    const ct = res.headers?.get('content-type') || '';
    if (ct.includes('application/json')) {
      return { type: 'json', data: await res.json() };
    }
    const blob = await res.blob();
    return { type: 'blob', url: URL.createObjectURL(blob) };
  },
  downloadFile: async (path, filename) => {
    if (IS_GITHUB_PAGES) {
      const res = await handleStandaloneApi(path, { method: 'GET' });
      if (res && res.blobUrl) {
        const a = document.createElement('a');
        a.href = res.blobUrl;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        a.remove();
        return;
      }
      throw new Error('File not available in browser memory.');
    }
    const res = await request(path, { method: 'GET' });
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  },
};
