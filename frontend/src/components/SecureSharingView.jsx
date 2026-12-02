import React, { useEffect, useState } from 'react';
import { Share2, Lock, Copy, Check, AlertTriangle, Ban, Clock, Eye, Download } from 'lucide-react';
import { api } from '../api';

export default function SecureSharingView({ preselectedDocId }) {
  const [docs, setDocs] = useState([]);
  const [links, setLinks] = useState([]);
  const [docId, setDocId] = useState(preselectedDocId ? String(preselectedDocId) : '');
  const [preflight, setPreflight] = useState(null);
  const [useMasked, setUseMasked] = useState(true);
  const [password, setPassword] = useState('');
  const [expiryPreset, setExpiryPreset] = useState('24h');
  const [maxAccesses, setMaxAccesses] = useState(5);
  const [allowDownload, setAllowDownload] = useState(true);
  const [allowPreview, setAllowPreview] = useState(true);
  const [createdToken, setCreatedToken] = useState('');
  const [copied, setCopied] = useState(false);
  const [creating, setCreating] = useState(false);

  const loadAll = async () => {
    const [dRes, lRes] = await Promise.all([api.listDocuments(), api.listShareLinks()]);
    const list = dRes.documents || [];
    setDocs(list);
    setLinks(lRes.links || []);
    if (!docId && list.length > 0) {
      setDocId(String(list[0].document_id));
    }
  };

  useEffect(() => {
    loadAll();
  }, []);

  useEffect(() => {
    if (preselectedDocId) setDocId(String(preselectedDocId));
  }, [preselectedDocId]);

  useEffect(() => {
    if (!docId) return;
    api.sharingPreflight(Number(docId)).then(setPreflight).catch(() => setPreflight(null));
  }, [docId]);

  const handleCreate = async (e) => {
    e.preventDefault();
    if (!docId) return;
    setCreating(true);
    setCreatedToken('');
    try {
      const res = await api.createShareLink({
        document_id: Number(docId),
        use_masked: useMasked,
        password: password || null,
        expiry_preset: expiryPreset,
        max_accesses: Number(maxAccesses),
        allow_download: allowDownload,
        allow_preview: allowPreview,
      });
      setCreatedToken(res.share_token);
      setPassword('');
      loadAll();
    } finally {
      setCreating(false);
    }
  };

  const shareUrl = createdToken ? `${window.location.origin}/?share=${createdToken}` : '';

  const copyUrl = () => {
    navigator.clipboard.writeText(shareUrl);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  return (
    <div className="space-y-6">
      {/* Create Sharing Link Card */}
      <form onSubmit={handleCreate} className="bg-white rounded-2xl p-6 border border-slate-200/80 shadow-sm space-y-5">
        <div>
          <h2 className="text-lg font-bold text-slate-900 flex items-center gap-2">
            <Share2 className="w-5 h-5 text-teal-600" />
            Create Secure Sharing Link
          </h2>
          <p className="text-xs text-slate-500 mt-0.5">
            Share protected documents externally with cryptographic tokens, Argon2id passwords, expiration, and access limits.
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div>
            <label className="block text-xs font-bold text-slate-600 uppercase mb-1">Select Document</label>
            <select
              value={docId}
              onChange={(e) => setDocId(e.target.value)}
              className="w-full px-3.5 py-2.5 rounded-xl border border-slate-200 text-sm bg-white"
            >
              {docs.map((d) => (
                <option key={d.document_id} value={d.document_id}>
                  {d.file_name} ({d.status})
                </option>
              ))}
            </select>
          </div>

          <div>
            <label className="block text-xs font-bold text-slate-600 uppercase mb-1">Optional Password Protection</label>
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Leave blank for token-only access"
              className="w-full px-3.5 py-2.5 rounded-xl border border-slate-200 text-sm"
            />
          </div>
        </div>

        {preflight?.warning && (
          <div className="p-4 rounded-xl bg-amber-50 border border-amber-200 text-amber-900 text-xs flex items-start gap-2.5">
            <AlertTriangle className="w-4 h-4 text-amber-600 shrink-0 mt-0.5" />
            <div>
              <p className="font-bold">Unprotected Document Warning (Risk: {preflight.risk_level})</p>
              <p>{preflight.warning}</p>
            </div>
          </div>
        )}

        <div className="grid grid-cols-1 sm:grid-cols-4 gap-4">
          <div>
            <label className="block text-xs font-bold text-slate-600 uppercase mb-1">Link Expiration</label>
            <select
              value={expiryPreset}
              onChange={(e) => setExpiryPreset(e.target.value)}
              className="w-full px-3 py-2 rounded-xl border border-slate-200 text-sm bg-white"
            >
              <option value="1h">1 Hour</option>
              <option value="24h">24 Hours</option>
              <option value="7d">7 Days</option>
              <option value="30d">30 Days</option>
            </select>
          </div>

          <div>
            <label className="block text-xs font-bold text-slate-600 uppercase mb-1">Max Accesses</label>
            <input
              type="number"
              min={1}
              max={500}
              value={maxAccesses}
              onChange={(e) => setMaxAccesses(e.target.value)}
              className="w-full px-3 py-2 rounded-xl border border-slate-200 text-sm"
            />
          </div>

          <div className="flex flex-col justify-center gap-2 pt-2">
            <label className="inline-flex items-center gap-2 text-xs font-semibold text-slate-700 cursor-pointer">
              <input type="checkbox" checked={useMasked} onChange={(e) => setUseMasked(e.target.checked)} />
              Prefer Masked Version
            </label>
            <label className="inline-flex items-center gap-2 text-xs font-semibold text-slate-700 cursor-pointer">
              <input type="checkbox" checked={allowPreview} onChange={(e) => setAllowPreview(e.target.checked)} />
              Allow Preview
            </label>
          </div>

          <div className="flex flex-col justify-center gap-2 pt-2">
            <label className="inline-flex items-center gap-2 text-xs font-semibold text-slate-700 cursor-pointer">
              <input type="checkbox" checked={allowDownload} onChange={(e) => setAllowDownload(e.target.checked)} />
              Allow Download
            </label>
          </div>
        </div>

        <div className="flex justify-end">
          <button
            type="submit"
            disabled={!docId || creating}
            className="px-5 py-2.5 rounded-xl bg-[#0F3D5E] hover:bg-[#0c314c] text-white text-sm font-bold cursor-pointer disabled:opacity-50"
          >
            {creating ? 'Generating...' : 'Generate Secure Link'}
          </button>
        </div>

        {createdToken && (
          <div className="p-4 rounded-2xl bg-emerald-50 border border-emerald-200 space-y-2">
            <p className="text-xs font-bold text-emerald-900">Secure Link Created (Copy now — raw token is not stored in database):</p>
            <div className="flex items-center gap-2">
              <input
                readOnly
                value={shareUrl}
                className="flex-1 px-3 py-2 rounded-xl bg-white border border-emerald-200 text-xs font-mono text-slate-800"
              />
              <button
                type="button"
                onClick={copyUrl}
                className="px-4 py-2 rounded-xl bg-emerald-700 text-white text-xs font-bold inline-flex items-center gap-1.5 cursor-pointer"
              >
                {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                {copied ? 'Copied' : 'Copy'}
              </button>
            </div>
          </div>
        )}
      </form>

      {/* Sharing Management Dashboard */}
      <div className="bg-white rounded-2xl border border-slate-200/80 shadow-sm overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-100">
          <h3 className="text-base font-bold text-slate-900">Sharing Management & Access Monitoring</h3>
        </div>
        <div className="divide-y divide-slate-100">
          {links.length === 0 ? (
            <div className="p-8 text-center text-xs text-slate-400">No sharing links created yet.</div>
          ) : (
            links.map((l) => (
              <div key={l.share_id} className="p-5 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="font-bold text-sm text-slate-900">{l.file_name}</span>
                      <span className={`text-[11px] font-bold px-2.5 py-0.5 rounded-full ${
                        l.status === 'Active' ? 'bg-emerald-50 text-emerald-700' : 'bg-rose-50 text-rose-700'
                      }`}>
                        {l.status}
                      </span>
                      {l.is_masked_version && (
                        <span className="text-[11px] font-semibold px-2 py-0.5 rounded bg-teal-50 text-teal-700">Masked Copy</span>
                      )}
                      {l.password_protected && (
                        <span className="text-[11px] font-semibold px-2 py-0.5 rounded bg-indigo-50 text-indigo-700 inline-flex items-center gap-1">
                          <Lock className="w-3 h-3" /> Password
                        </span>
                      )}
                    </div>
                    <p className="text-xs text-slate-500 mt-1 flex flex-wrap gap-3">
                      <span><Clock className="w-3 h-3 inline mr-1" />Expires: {new Date(l.expires_at).toLocaleString()}</span>
                      <span>Accesses: {l.access_count}/{l.max_accesses}</span>
                      <span>Failed Pw: {l.failed_attempts}</span>
                      <span><Eye className="w-3 h-3 inline mr-0.5" />{l.allow_preview ? 'Yes' : 'No'}</span>
                      <span><Download className="w-3 h-3 inline mr-0.5" />{l.allow_download ? 'Yes' : 'No'}</span>
                    </p>
                  </div>

                  {l.status === 'Active' && (
                    <button
                      onClick={async () => { await api.revokeShareLink(l.share_id); loadAll(); }}
                      className="px-3 py-1.5 rounded-lg bg-rose-50 hover:bg-rose-100 text-rose-700 text-xs font-bold inline-flex items-center gap-1 cursor-pointer"
                    >
                      <Ban className="w-3.5 h-3.5" /> Revoke
                    </button>
                  )}
                </div>

                {l.logs.length > 0 && (
                  <div className="flex flex-wrap gap-1.5">
                    {l.logs.slice(0, 6).map((lg, idx) => (
                      <span key={idx} className="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-100 text-slate-600">
                        {lg.event_type} ({lg.ip_address})
                      </span>
                    ))}
                  </div>
                )}
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
