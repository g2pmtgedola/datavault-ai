import React, { useEffect, useState } from 'react';
import { GitCompare, Upload, BadgeCheck, ShieldAlert, ArrowRight, Loader2 } from 'lucide-react';
import { api } from '../api';
import { RiskBadge } from './DashboardView';

export default function VersionCompareView({ preselectedDocId }) {
  const [docs, setDocs] = useState([]);
  const [docId, setDocId] = useState(preselectedDocId ? String(preselectedDocId) : '');
  const [versions, setVersions] = useState([]);
  const [leftId, setLeftId] = useState('');
  const [rightId, setRightId] = useState('');
  const [compareResult, setCompareResult] = useState(null);
  const [leftPreview, setLeftPreview] = useState('');
  const [rightPreview, setRightPreview] = useState('');
  const [loading, setLoading] = useState(false);

  const loadDocs = async () => {
    const res = await api.listDocuments();
    const list = res.documents || [];
    setDocs(list);
    if (!docId && list.length > 0) {
      setDocId(String(list[0].document_id));
    }
  };

  useEffect(() => {
    loadDocs();
  }, []);

  useEffect(() => {
    if (preselectedDocId) setDocId(String(preselectedDocId));
  }, [preselectedDocId]);

  const loadVersions = async (id) => {
    if (!id) return;
    const res = await api.listVersions(Number(id));
    const list = res.versions || [];
    setVersions(list);
    setCompareResult(null);
    if (list.length >= 2) {
      setLeftId(String(list[0].version_id));
      setRightId(String(list[list.length - 1].version_id));
    } else if (list.length === 1) {
      setLeftId(String(list[0].version_id));
      setRightId(String(list[0].version_id));
    }
  };

  useEffect(() => {
    loadVersions(docId);
  }, [docId]);

  const handleCompare = async () => {
    if (!docId || !leftId || !rightId) return;
    setLoading(true);
    try {
      const res = await api.compareVersions(Number(docId), Number(leftId), Number(rightId));
      setCompareResult(res);

      const [lp, rp] = await Promise.all([
        api.fetchBlobUrl(`/api/versions/${docId}/${leftId}/preview`).catch(() => null),
        api.fetchBlobUrl(`/api/versions/${docId}/${rightId}/preview`).catch(() => null),
      ]);
      setLeftPreview(lp?.type === 'blob' ? lp.url : '');
      setRightPreview(rp?.type === 'blob' ? rp.url : '');
    } finally {
      setLoading(false);
    }
  };

  const handleUploadNewVersion = async (e) => {
    const f = e.target.files?.[0];
    if (!f || !docId) return;
    setLoading(true);
    try {
      await api.uploadNewVersion(Number(docId), f);
      await loadVersions(docId);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Controls */}
      <div className="bg-white rounded-2xl p-6 border border-slate-200/80 shadow-sm space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-lg font-bold text-slate-900 flex items-center gap-2">
              <GitCompare className="w-5 h-5 text-indigo-600" />
              Document Version Comparison
            </h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Compare Original vs Masked or Updated document versions side-by-side to verify sensitive data removal.
            </p>
          </div>
          {docId && (
            <label className="px-4 py-2 rounded-xl bg-slate-100 hover:bg-slate-200 text-xs font-bold text-slate-800 inline-flex items-center gap-1.5 cursor-pointer">
              <Upload className="w-3.5 h-3.5" /> Upload New Version
              <input type="file" accept=".pdf,.docx,.jpg,.jpeg,.png" className="hidden" onChange={handleUploadNewVersion} />
            </label>
          )}
        </div>

        <div className="grid grid-cols-1 md:grid-cols-4 gap-3 items-end">
          <div>
            <label className="block text-[11px] font-bold uppercase text-slate-500 mb-1">Document</label>
            <select value={docId} onChange={(e) => setDocId(e.target.value)} className="w-full px-3 py-2 rounded-xl border border-slate-200 text-sm bg-white">
              {docs.map((d) => <option key={d.document_id} value={d.document_id}>{d.file_name}</option>)}
            </select>
          </div>
          <div>
            <label className="block text-[11px] font-bold uppercase text-slate-500 mb-1">Left (Baseline)</label>
            <select value={leftId} onChange={(e) => setLeftId(e.target.value)} className="w-full px-3 py-2 rounded-xl border border-slate-200 text-sm bg-white">
              {versions.map((v) => (
                <option key={v.version_id} value={v.version_id}>
                  v{v.version_number} ({v.version_type}) — {v.risk_level}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="block text-[11px] font-bold uppercase text-slate-500 mb-1">Right (Target)</label>
            <select value={rightId} onChange={(e) => setRightId(e.target.value)} className="w-full px-3 py-2 rounded-xl border border-slate-200 text-sm bg-white">
              {versions.map((v) => (
                <option key={v.version_id} value={v.version_id}>
                  v{v.version_number} ({v.version_type}) — {v.risk_level}
                </option>
              ))}
            </select>
          </div>
          <button
            onClick={handleCompare}
            disabled={!leftId || !rightId || loading}
            className="px-5 py-2.5 rounded-xl bg-[#0F3D5E] hover:bg-[#0c314c] text-white text-sm font-bold inline-flex items-center justify-center gap-2 cursor-pointer disabled:opacity-50"
          >
            {loading ? <Loader2 className="w-4 h-4 animate-spin" /> : <GitCompare className="w-4 h-4" />}
            Compare Versions
          </button>
        </div>
      </div>

      {/* Comparison Results */}
      {compareResult && (
        <div className="space-y-6">
          {/* Summary Banner */}
          <div className={`p-5 rounded-2xl border flex items-start gap-3.5 ${
            compareResult.verification_passed ? 'bg-emerald-50 border-emerald-200' : 'bg-amber-50 border-amber-200'
          }`}>
            {compareResult.verification_passed ? (
              <BadgeCheck className="w-6 h-6 text-emerald-700 shrink-0 mt-0.5" />
            ) : (
              <ShieldAlert className="w-6 h-6 text-amber-700 shrink-0 mt-0.5" />
            )}
            <div className="space-y-1">
              <p className="text-sm font-bold text-slate-900">{compareResult.summary}</p>
              <div className="flex flex-wrap items-center gap-3 text-xs pt-1">
                <span>Left: <RiskBadge level={compareResult.left.risk_level} score={compareResult.left.risk_score} /></span>
                <ArrowRight className="w-3.5 h-3.5 text-slate-400" />
                <span>Right: <RiskBadge level={compareResult.right.risk_level} score={compareResult.right.risk_score} /></span>
                <span className="font-mono font-bold text-slate-700">
                  Removed/Masked: {compareResult.removed_or_masked.length} | Still Exposed: {compareResult.still_present.length} | New: {compareResult.newly_detected.length}
                </span>
              </div>
            </div>
          </div>

          {/* Side-by-Side Visual Previews */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="bg-white rounded-2xl border border-slate-200/80 shadow-sm overflow-hidden">
              <div className="px-5 py-3 bg-slate-50 border-b border-slate-100 text-xs font-bold text-slate-700 flex justify-between">
                <span>Left: v{compareResult.left.version_number} ({compareResult.left.version_type})</span>
                <span>{compareResult.left.total_detected} detections</span>
              </div>
              <div className="p-4 bg-slate-100 flex justify-center min-h-[340px]">
                {leftPreview ? <img src={leftPreview} alt="Left version" className="max-h-96 rounded-lg shadow" /> : <span className="text-xs text-slate-400 self-center">Text/DOCX version</span>}
              </div>
            </div>

            <div className="bg-white rounded-2xl border border-slate-200/80 shadow-sm overflow-hidden">
              <div className="px-5 py-3 bg-slate-50 border-b border-slate-100 text-xs font-bold text-slate-700 flex justify-between">
                <span>Right: v{compareResult.right.version_number} ({compareResult.right.version_type})</span>
                <span>{compareResult.right.total_detected} detections</span>
              </div>
              <div className="p-4 bg-slate-100 flex justify-center min-h-[340px]">
                {rightPreview ? <img src={rightPreview} alt="Right version" className="max-h-96 rounded-lg shadow" /> : <span className="text-xs text-slate-400 self-center">Text/DOCX version</span>}
              </div>
            </div>
          </div>

          {/* Entity Diff Lists */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div className="bg-white rounded-2xl p-4 border border-emerald-200/80">
              <h4 className="text-xs font-bold uppercase text-emerald-700 mb-2">Removed / Masked ({compareResult.removed_or_masked.length})</h4>
              <div className="space-y-1.5 text-xs">
                {compareResult.removed_or_masked.map((i, idx) => (
                  <div key={idx} className="p-2 rounded-lg bg-emerald-50/70 font-mono">
                    {i.entity_type}: {i.masked_value}
                  </div>
                ))}
                {compareResult.removed_or_masked.length === 0 && <p className="text-slate-400">None</p>}
              </div>
            </div>
            <div className="bg-white rounded-2xl p-4 border border-rose-200/80">
              <h4 className="text-xs font-bold uppercase text-rose-700 mb-2">Still Exposed ({compareResult.still_present.length})</h4>
              <div className="space-y-1.5 text-xs">
                {compareResult.still_present.map((i, idx) => (
                  <div key={idx} className="p-2 rounded-lg bg-rose-50/70 font-mono">
                    {i.entity_type}: {i.masked_value}
                  </div>
                ))}
                {compareResult.still_present.length === 0 && <p className="text-slate-400">None (Clean!)</p>}
              </div>
            </div>
            <div className="bg-white rounded-2xl p-4 border border-amber-200/80">
              <h4 className="text-xs font-bold uppercase text-amber-700 mb-2">Newly Detected ({compareResult.newly_detected.length})</h4>
              <div className="space-y-1.5 text-xs">
                {compareResult.newly_detected.map((i, idx) => (
                  <div key={idx} className="p-2 rounded-lg bg-amber-50/70 font-mono">
                    {i.entity_type}: {i.masked_value}
                  </div>
                ))}
                {compareResult.newly_detected.length === 0 && <p className="text-slate-400">None</p>}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
