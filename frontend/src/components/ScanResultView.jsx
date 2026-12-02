import React, { useEffect, useState } from 'react';
import {
  ShieldCheck,
  ShieldAlert,
  Download,
  FileText,
  CheckSquare,
  Square,
  Sparkles,
  Lock,
  Loader2,
  ArrowLeft,
  BadgeCheck,
} from 'lucide-react';
import { api } from '../api';
import { RiskBadge } from './DashboardView';

export default function ScanResultView({ scanId, onBack }) {
  const [scan, setScan] = useState(null);
  const [selectedIds, setSelectedIds] = useState(new Set());
  const [preview, setPreview] = useState(null);
  const [flatten, setFlatten] = useState(true);
  const [masking, setMasking] = useState(false);
  const [maskedInfo, setMaskedInfo] = useState(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let revokeUrl = null;
    setLoading(true);
    api.getScan(scanId)
      .then(async (data) => {
        setScan(data);
        setMaskedInfo(data.masked_output || null);
        const initialSelected = new Set(
          data.detections.filter((d) => d.is_selected_for_mask).map((d) => d.detection_id)
        );
        setSelectedIds(initialSelected);

        try {
          const prev = await api.fetchBlobUrl(`/api/documents/${data.document_id}/preview?page=1`);
          if (prev.type === 'blob') {
            revokeUrl = prev.url;
          }
          setPreview(prev);
        } catch {
          setPreview(null);
        }
      })
      .catch((err) => setError(err.message))
      .finally(() => setLoading(false));

    return () => {
      if (revokeUrl) URL.revokeObjectURL(revokeUrl);
    };
  }, [scanId]);

  const toggleId = (id) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const handleMask = async () => {
    if (!scan) return;
    setError('');
    setMasking(true);
    try {
      const res = await api.maskScan(scan.scan_id, Array.from(selectedIds), flatten);
      setMaskedInfo(res);
    } catch (err) {
      setError(err.message);
    } finally {
      setMasking(false);
    }
  };

  if (loading) {
    return (
      <div className="bg-white rounded-2xl p-12 border border-slate-200 flex items-center justify-center gap-3 text-slate-500">
        <Loader2 className="w-5 h-5 animate-spin text-sky-600" />
        Loading AI Scan Analysis...
      </div>
    );
  }

  if (!scan) {
    return (
      <div className="bg-white rounded-2xl p-8 border border-rose-200 text-rose-700">
        {error || 'Scan not found.'}
      </div>
    );
  }

  const scoreColor =
    scan.risk_score >= 80
      ? 'text-rose-600'
      : scan.risk_score >= 60
      ? 'text-orange-600'
      : scan.risk_score >= 30
      ? 'text-amber-600'
      : 'text-emerald-600';

  return (
    <div className="space-y-6">
      {/* Top Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <button
          onClick={onBack}
          className="inline-flex items-center gap-1.5 text-sm font-semibold text-slate-600 hover:text-slate-900 cursor-pointer"
        >
          <ArrowLeft className="w-4 h-4" />
          Back to Dashboard
        </button>

        <button
          onClick={() => api.downloadFile(`/api/scans/${scan.scan_id}/report`, `DataVault_Report_${scan.scan_id}.pdf`)}
          className="px-4 py-2 rounded-xl bg-white border border-slate-200 hover:bg-slate-50 text-slate-800 text-xs font-semibold inline-flex items-center gap-2 shadow-sm cursor-pointer"
        >
          <FileText className="w-4 h-4 text-sky-700" />
          Download Privacy Report (PDF)
        </button>
      </div>

      {/* Risk Summary Card */}
      <div className="bg-white rounded-2xl p-6 border border-slate-200/80 shadow-sm grid grid-cols-1 lg:grid-cols-12 gap-6 items-center">
        <div className="lg:col-span-8 space-y-2">
          <div className="flex flex-wrap items-center gap-2.5">
            <h2 className="text-xl font-extrabold text-slate-900">{scan.file_name}</h2>
            <RiskBadge level={scan.risk_level} score={scan.risk_score} />
            <span className="text-xs px-2.5 py-0.5 rounded-full bg-slate-100 text-slate-600 font-medium">
              Engine: {scan.ocr_engine_used}
            </span>
          </div>
          <p className="text-sm text-slate-600">{scan.ai_summary}</p>
          <p className="text-xs text-slate-400">
            Security Notice: Original sensitive values are never persisted in plain text in the database. Only masked previews and HMAC digests are stored.
          </p>
        </div>

        <div className="lg:col-span-4 flex items-center justify-start lg:justify-end gap-5">
          <div className="text-center px-6 py-3 rounded-2xl bg-slate-50 border border-slate-200/80">
            <p className="text-[11px] font-bold uppercase tracking-wider text-slate-500">Risk Score</p>
            <p className={`text-4xl font-black ${scoreColor}`}>{scan.risk_score}</p>
            <p className="text-[11px] text-slate-400">out of 100</p>
          </div>
          <div className="text-center px-6 py-3 rounded-2xl bg-slate-50 border border-slate-200/80">
            <p className="text-[11px] font-bold uppercase tracking-wider text-slate-500">Detected</p>
            <p className="text-4xl font-black text-slate-900">{scan.total_detected}</p>
            <p className="text-[11px] text-slate-400">entities</p>
          </div>
        </div>
      </div>

      {error && (
        <div className="p-4 rounded-xl bg-rose-50 border border-rose-200 text-rose-700 text-sm font-medium">
          {error}
        </div>
      )}

      {/* Post-Masking Verification Certificate */}
      {maskedInfo && (
        <div
          className={`rounded-2xl p-5 border flex flex-col md:flex-row md:items-center justify-between gap-4 ${
            maskedInfo.verification_passed
              ? 'bg-emerald-50/80 border-emerald-200'
              : 'bg-amber-50 border-amber-200'
          }`}
        >
          <div className="flex items-start gap-3.5">
            <div className="p-2.5 rounded-xl bg-emerald-100 text-emerald-700 shrink-0">
              <BadgeCheck className="w-6 h-6" />
            </div>
            <div>
              <h3 className="text-sm font-extrabold text-emerald-950">
                {maskedInfo.verification_passed
                  ? 'Step 7 Verification Passed — 0% Recoverable Sensitive Text'
                  : 'Masking Generated — Manual Check Recommended'}
              </h3>
              <p className="text-xs text-emerald-800 mt-0.5">
                Re-scanned output using PyMuPDF & pypdf text extractors. Leaked entities found:{' '}
                <span className="font-mono font-bold">
                  {maskedInfo.verification_details?.leaked_entities_found ?? 0}
                </span>{' '}
                • Copy-paste recoverable:{' '}
                <span className="font-mono font-bold">
                  {maskedInfo.verification_details?.copy_paste_recoverable ? 'YES' : 'NO'}
                </span>
              </p>
            </div>
          </div>

          <button
            onClick={() =>
              api.downloadFile(
                `/api/masked/${maskedInfo.masked_id}/download`,
                `${scan.file_name.replace(/\.[^.]+$/, '')}_MASKED.pdf`
              )
            }
            className="px-5 py-2.5 rounded-xl bg-emerald-700 hover:bg-emerald-800 text-white text-sm font-bold inline-flex items-center gap-2 shadow-sm shrink-0 cursor-pointer"
          >
            <Download className="w-4 h-4" />
            Download Masked PDF
          </button>
        </div>
      )}

      {/* Split Pane: Document Preview + Detections */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Left: Preview */}
        <div className="lg:col-span-5 bg-white rounded-2xl border border-slate-200/80 shadow-sm overflow-hidden flex flex-col">
          <div className="px-5 py-3.5 border-b border-slate-100 flex items-center justify-between bg-slate-50/70">
            <span className="text-xs font-bold text-slate-700 uppercase tracking-wider">
              Encrypted Document Preview (Page 1)
            </span>
            <span className="inline-flex items-center gap-1 text-[11px] font-semibold text-teal-700">
              <Lock className="w-3 h-3" /> In-Memory Decrypted
            </span>
          </div>
          <div className="p-4 bg-slate-100/70 flex-1 flex items-center justify-center min-h-[420px]">
            {preview?.type === 'blob' ? (
              <img
                src={preview.url}
                alt="Document preview"
                className="max-h-[540px] w-auto rounded-lg shadow-md border border-slate-200 bg-white"
              />
            ) : preview?.type === 'pdf_iframe' ? (
              <iframe
                src={preview.url}
                title="PDF Preview"
                className="w-full h-[520px] rounded-lg border border-slate-200 bg-white"
              />
            ) : preview?.type === 'json' ? (
              <pre className="w-full h-[460px] overflow-auto bg-white p-4 rounded-xl border border-slate-200 text-xs font-mono text-slate-700 whitespace-pre-wrap">
                {preview.data.text_preview}
              </pre>
            ) : (
              <p className="text-xs text-slate-400">Preview unavailable for this file.</p>
            )}
          </div>
        </div>

        {/* Right: Detections & Masking Controls */}
        <div className="lg:col-span-7 bg-white rounded-2xl border border-slate-200/80 shadow-sm flex flex-col overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-100 flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="text-base font-bold text-slate-900">Detected Sensitive Information</h3>
              <p className="text-xs text-slate-500">
                Review AI detections and select which items to permanently redact.
              </p>
            </div>
            <div className="flex items-center gap-2 text-xs">
              <button
                type="button"
                onClick={() => setSelectedIds(new Set(scan.detections.map((d) => d.detection_id)))}
                className="px-2.5 py-1 rounded-lg bg-slate-100 hover:bg-slate-200 font-semibold text-slate-700 cursor-pointer"
              >
                Select All
              </button>
              <button
                type="button"
                onClick={() => setSelectedIds(new Set())}
                className="px-2.5 py-1 rounded-lg bg-slate-100 hover:bg-slate-200 font-semibold text-slate-700 cursor-pointer"
              >
                Clear
              </button>
            </div>
          </div>

          <div className="divide-y divide-slate-100 max-h-[440px] overflow-y-auto">
            {scan.detections.length > 0 ? (
              scan.detections.map((d) => {
                const checked = selectedIds.has(d.detection_id);
                return (
                  <div
                    key={d.detection_id}
                    onClick={() => toggleId(d.detection_id)}
                    className={`px-6 py-3.5 flex items-center justify-between gap-4 cursor-pointer transition ${
                      checked ? 'bg-sky-50/40 hover:bg-sky-50/70' : 'hover:bg-slate-50'
                    }`}
                  >
                    <div className="flex items-start gap-3">
                      {checked ? (
                        <CheckSquare className="w-5 h-5 text-sky-700 shrink-0 mt-0.5" />
                      ) : (
                        <Square className="w-5 h-5 text-slate-300 shrink-0 mt-0.5" />
                      )}
                      <div>
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-sm font-bold text-slate-900">{d.entity_type}</span>
                          <span className="text-[11px] font-semibold px-2 py-0.5 rounded bg-slate-100 text-slate-600">
                            {d.data_category}
                          </span>
                          <span className="text-[11px] font-mono px-2 py-0.5 rounded bg-indigo-50 text-indigo-700">
                            {d.detection_method}
                          </span>
                        </div>
                        <p className="text-xs font-mono text-slate-600 mt-1">
                          Preview: <span className="font-semibold text-slate-900">{d.masked_value}</span> • Page {d.page_number}
                        </p>
                      </div>
                    </div>

                    <div className="text-right shrink-0">
                      <span className="text-xs font-bold text-slate-700">
                        {Math.round(d.confidence * 100)}% conf.
                      </span>
                      <p className="text-[11px] text-slate-400">{d.sensitivity_level}</p>
                    </div>
                  </div>
                );
              })
            ) : (
              <div className="p-10 text-center text-slate-400 text-sm">
                <ShieldCheck className="w-8 h-8 mx-auto mb-2 text-emerald-500" />
                No sensitive personal or financial information was detected in this document.
              </div>
            )}
          </div>

          {/* Masking Action Footer */}
          <div className="px-6 py-4 bg-slate-50 border-t border-slate-200/80 flex flex-wrap items-center justify-between gap-4 mt-auto">
            <label className="inline-flex items-center gap-2 text-xs font-semibold text-slate-700 cursor-pointer">
              <input
                type="checkbox"
                checked={flatten}
                onChange={(e) => setFlatten(e.target.checked)}
                className="rounded border-slate-300 text-sky-700 focus:ring-sky-500"
              />
              Flatten & Rasterize PDF (Prevents copy-paste & search recovery)
            </label>

            <button
              type="button"
              disabled={masking || selectedIds.size === 0}
              onClick={handleMask}
              className="px-5 py-2.5 rounded-xl bg-[#0F3D5E] hover:bg-[#0c314c] text-white text-sm font-bold inline-flex items-center gap-2 shadow-sm disabled:opacity-50 transition cursor-pointer"
            >
              {masking ? <Loader2 className="w-4 h-4 animate-spin" /> : <Sparkles className="w-4 h-4 text-teal-300" />}
              {masking ? 'Redacting & Verifying...' : `Mask ${selectedIds.size} Selected & Verify`}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
