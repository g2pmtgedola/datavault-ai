import React, { useEffect, useState } from 'react';
import { ShieldCheck, Lock, Download, AlertTriangle, Loader2 } from 'lucide-react';
import { api } from '../api';

export default function PublicSharePage({ shareToken }) {
  const [meta, setMeta] = useState(null);
  const [error, setError] = useState('');
  const [password, setPassword] = useState('');
  const [ticket, setTicket] = useState('');
  const [authorized, setAuthorized] = useState(false);
  const [previewUrl, setPreviewUrl] = useState('');
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    setLoading(true);
    api.publicShareMeta(shareToken)
      .then(async (m) => {
        setMeta(m);
        if (!m.password_required) {
          const v = await api.publicShareVerify(shareToken, '');
          setTicket(v.ticket);
          setAuthorized(true);
          if (m.allow_preview) {
            const pRes = await fetch(`/api/public/share/${shareToken}/preview?ticket=${encodeURIComponent(v.ticket)}`);
            if (pRes.ok) {
              setPreviewUrl(URL.createObjectURL(await pRes.blob()));
            }
          }
        }
      })
      .catch((err) => setError(err.message))
      .finally(() => setLoading(false));
  }, [shareToken]);

  const handleVerifyPassword = async (e) => {
    e.preventDefault();
    setError('');
    try {
      const v = await api.publicShareVerify(shareToken, password);
      setTicket(v.ticket);
      setAuthorized(true);
      if (meta?.allow_preview) {
        const pRes = await fetch(`/api/public/share/${shareToken}/preview?ticket=${encodeURIComponent(v.ticket)}`);
        if (pRes.ok) {
          setPreviewUrl(URL.createObjectURL(await pRes.blob()));
        }
      }
    } catch (err) {
      setError(err.message);
    }
  };

  const handleDownload = async () => {
    const res = await fetch(`/api/public/share/${shareToken}/download?ticket=${encodeURIComponent(ticket)}`);
    if (!res.ok) {
      const e = await res.json().catch(() => ({}));
      setError(e.detail || 'Download blocked');
      return;
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = meta?.file_name || 'shared_document.pdf';
    document.body.appendChild(a);
    a.click();
    a.remove();
  };

  return (
    <div className="min-h-screen bg-slate-50 flex items-center justify-center p-4">
      <div className="max-w-xl w-full bg-white rounded-3xl p-8 border border-slate-200 shadow-lg space-y-5">
        <div className="flex items-center gap-2.5">
          <div className="w-10 h-10 rounded-xl bg-[#0F3D5E] text-white flex items-center justify-center">
            <ShieldCheck className="w-5 h-5" />
          </div>
          <div>
            <h1 className="text-lg font-extrabold text-slate-900">DATAVAULT AI — Secure External Share</h1>
            <p className="text-xs text-slate-500">Zero-trust encrypted document delivery</p>
          </div>
        </div>

        {loading ? (
          <div className="py-10 flex items-center justify-center gap-2 text-slate-500 text-sm">
            <Loader2 className="w-4 h-4 animate-spin" /> Validating sharing token...
          </div>
        ) : error && !meta ? (
          <div className="p-4 rounded-xl bg-rose-50 border border-rose-200 text-rose-700 text-sm flex items-start gap-2">
            <AlertTriangle className="w-5 h-5 shrink-0" />
            <div>
              <p className="font-bold">Access Unavailable</p>
              <p>{error}</p>
            </div>
          </div>
        ) : (
          <>
            <div className="p-4 rounded-2xl bg-slate-50 border border-slate-200 text-sm space-y-1">
              <p className="font-bold text-slate-900">{meta?.file_name}</p>
              <p className="text-xs text-slate-500">
                {meta?.is_protected_version ? 'Protected Masked Version' : 'Original Version'} • Expires:{' '}
                {new Date(meta?.expires_at).toLocaleString()}
              </p>
            </div>

            {error && (
              <div className="p-3 rounded-xl bg-rose-50 border border-rose-200 text-rose-700 text-xs font-semibold">
                {error}
              </div>
            )}

            {!authorized && meta?.password_required ? (
              <form onSubmit={handleVerifyPassword} className="space-y-3">
                <label className="block text-xs font-bold text-slate-600 uppercase">
                  <Lock className="w-3.5 h-3.5 inline mr-1" /> Enter Sharing Password
                </label>
                <input
                  type="password"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Enter password provided by sender"
                  className="w-full px-3.5 py-2.5 rounded-xl border border-slate-200 text-sm"
                />
                <button
                  type="submit"
                  className="w-full py-2.5 rounded-xl bg-[#0F3D5E] text-white text-sm font-bold cursor-pointer"
                >
                  Unlock Document
                </button>
              </form>
            ) : (
              <div className="space-y-4">
                {previewUrl && (
                  <div className="border border-slate-200 rounded-2xl p-3 bg-slate-100 flex justify-center">
                    <img src={previewUrl} alt="Shared preview" className="max-h-96 rounded-lg shadow-sm" />
                  </div>
                )}
                {meta?.allow_download ? (
                  <button
                    onClick={handleDownload}
                    className="w-full py-3 rounded-xl bg-emerald-700 hover:bg-emerald-800 text-white text-sm font-bold inline-flex items-center justify-center gap-2 cursor-pointer"
                  >
                    <Download className="w-4 h-4" /> Download Shared Document
                  </button>
                ) : (
                  <p className="text-center text-xs text-slate-500">Downloading is disabled by the document owner (Preview-only).</p>
                )}
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
}
