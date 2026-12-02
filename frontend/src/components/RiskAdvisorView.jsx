import React, { useEffect, useState } from 'react';
import { ShieldAlert, Sparkles, CheckCircle2, ArrowRight, FileWarning, History } from 'lucide-react';
import { api } from '../api';
import { RiskBadge } from './DashboardView';

export default function RiskAdvisorView({ onOpenScan, onOpenCompare, onOpenShare }) {
  const [dashboard, setDashboard] = useState(null);
  const [docs, setDocs] = useState([]);
  const [selectedScanId, setSelectedScanId] = useState('');
  const [intendedSharing, setIntendedSharing] = useState(true);
  const [analysis, setAnalysis] = useState(null);
  const [loading, setLoading] = useState(false);

  const loadData = async () => {
    const [adv, docRes] = await Promise.all([api.getAdvisorDashboard(), api.listDocuments()]);
    setDashboard(adv);
    const scanned = (docRes.documents || []).filter((d) => d.latest_scan_id);
    setDocs(scanned);
    if (!selectedScanId && scanned.length > 0) {
      setSelectedScanId(String(scanned[0].latest_scan_id));
    }
  };

  useEffect(() => {
    loadData();
  }, []);

  const handleAnalyze = async () => {
    if (!selectedScanId) return;
    setLoading(true);
    try {
      const res = await api.analyzeRiskAdvisor(Number(selectedScanId), intendedSharing);
      setAnalysis(res);
      loadData();
    } finally {
      setLoading(false);
    }
  };

  const metrics = dashboard?.metrics || {};

  return (
    <div className="space-y-6">
      {/* KPI Row */}
      <div className="grid grid-cols-2 lg:grid-cols-5 gap-4">
        {[
          { label: 'Analyzed Docs', val: metrics.total_analyzed ?? 0, cls: 'text-slate-900' },
          { label: 'High Risk', val: metrics.high_risk_documents ?? 0, cls: 'text-orange-600' },
          { label: 'Critical Risk', val: metrics.critical_risk_documents ?? 0, cls: 'text-rose-600' },
          { label: 'Needs Protection', val: metrics.requires_protection ?? 0, cls: 'text-amber-600' },
          { label: 'Protected Docs', val: metrics.successfully_protected ?? 0, cls: 'text-emerald-600' },
        ].map((m) => (
          <div key={m.label} className="bg-white rounded-2xl p-4 border border-slate-200/80 shadow-sm">
            <p className="text-[11px] font-bold uppercase text-slate-500">{m.label}</p>
            <p className={`text-2xl font-black mt-1 ${m.cls}`}>{m.val}</p>
          </div>
        ))}
      </div>

      {/* Analyzer Box */}
      <div className="bg-white rounded-2xl p-6 border border-slate-200/80 shadow-sm space-y-4">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div>
            <h2 className="text-lg font-bold text-slate-900 flex items-center gap-2">
              <Sparkles className="w-5 h-5 text-indigo-600" />
              AI Document Risk Advisor
            </h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Grounded in verified AI Scan & Risk Engine outputs — explains why a document is risky and recommends concrete actions.
            </p>
          </div>
        </div>

        <div className="flex flex-col md:flex-row items-stretch md:items-center gap-3">
          <select
            value={selectedScanId}
            onChange={(e) => setSelectedScanId(e.target.value)}
            className="flex-1 px-3.5 py-2.5 rounded-xl border border-slate-200 text-sm bg-white outline-none focus:border-sky-500"
          >
            {docs.length === 0 && <option value="">No scanned documents available</option>}
            {docs.map((d) => (
              <option key={d.document_id} value={d.latest_scan_id}>
                {d.file_name} — {d.risk_level} ({d.risk_score}/100)
              </option>
            ))}
          </select>

          <label className="inline-flex items-center gap-2 px-3.5 py-2.5 rounded-xl bg-slate-50 border border-slate-200 text-xs font-semibold text-slate-700 cursor-pointer">
            <input
              type="checkbox"
              checked={intendedSharing}
              onChange={(e) => setIntendedSharing(e.target.checked)}
            />
            Intended for External Sharing
          </label>

          <button
            disabled={!selectedScanId || loading}
            onClick={handleAnalyze}
            className="px-5 py-2.5 rounded-xl bg-[#0F3D5E] hover:bg-[#0c314c] text-white text-sm font-bold disabled:opacity-50 cursor-pointer"
          >
            {loading ? 'Analyzing...' : 'Generate Risk Advisory'}
          </button>
        </div>

        {/* Active Analysis Result */}
        {analysis && (
          <div className="mt-4 pt-5 border-t border-slate-100 space-y-5">
            <div className="p-5 rounded-2xl bg-gradient-to-r from-indigo-50/70 to-sky-50/70 border border-indigo-200/70">
              <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
                <div className="flex items-center gap-2">
                  <span className="text-sm font-extrabold text-slate-900">{analysis.file_name}</span>
                  <RiskBadge level={analysis.verified_risk_level} score={analysis.verified_risk_score} />
                </div>
                <span className="text-[11px] font-semibold px-2.5 py-0.5 rounded-full bg-white text-indigo-800 border border-indigo-200">
                  {analysis.is_masked ? 'Protected Version Verified' : 'Action Required'}
                </span>
              </div>
              <p className="text-sm text-slate-800 leading-relaxed">{analysis.ai_recommendation_summary}</p>
            </div>

            {/* Category Explanations */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {analysis.category_explanations.map((c) => (
                <div key={c.category} className="p-4 rounded-2xl border border-slate-200 bg-slate-50/60 space-y-1.5">
                  <div className="flex items-center justify-between">
                    <span className="text-sm font-bold text-slate-900">{c.category}</span>
                    <span className="text-xs font-mono font-semibold text-sky-800">{c.count} item(s) • {Math.round(c.avg_confidence * 100)}% conf</span>
                  </div>
                  <p className="text-xs text-slate-600"><strong className="text-slate-800">Why sensitive:</strong> {c.why_sensitive}</p>
                  <p className="text-xs text-rose-700"><strong>Exposure risk:</strong> {c.exposure_risk}</p>
                  <p className="text-xs text-teal-800"><strong>Recommended action:</strong> {c.recommended_action}</p>
                </div>
              ))}
            </div>

            {/* Actionable Buttons */}
            <div className="flex flex-wrap gap-2">
              {analysis.recommended_actions.map((act) => (
                <button
                  key={act.id}
                  onClick={() => {
                    if (act.id === 'mask' || act.id === 'review') onOpenScan(analysis.scan_id);
                    else if (act.id === 'share') onOpenShare(analysis.document_id);
                    else if (act.id === 'compare') onOpenCompare(analysis.document_id);
                  }}
                  className="px-4 py-2 rounded-xl bg-white border border-slate-200 hover:border-sky-400 hover:bg-sky-50 text-xs font-bold text-slate-800 inline-flex items-center gap-1.5 cursor-pointer shadow-xs"
                >
                  <CheckCircle2 className="w-3.5 h-3.5 text-teal-600" />
                  {act.label}
                  <ArrowRight className="w-3 h-3 text-slate-400" />
                </button>
              ))}
            </div>
          </div>
        )}
      </div>

      {/* Recommendation History */}
      <div className="bg-white rounded-2xl border border-slate-200/80 shadow-sm overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-100 flex items-center gap-2">
          <History className="w-4 h-4 text-slate-500" />
          <h3 className="text-sm font-bold text-slate-900">AI Recommendation History</h3>
        </div>
        <div className="divide-y divide-slate-100">
          {(dashboard?.history || []).length === 0 ? (
            <div className="p-8 text-center text-xs text-slate-400">No advisory history yet.</div>
          ) : (
            dashboard.history.map((h) => (
              <div key={h.rec_id} className="p-5 flex flex-col md:flex-row md:items-center justify-between gap-3 hover:bg-slate-50/70">
                <div className="space-y-1">
                  <div className="flex items-center gap-2">
                    <FileWarning className="w-4 h-4 text-amber-600" />
                    <span className="text-sm font-bold text-slate-900">{h.file_name}</span>
                    <RiskBadge level={h.risk_level} score={h.risk_score} />
                  </div>
                  <p className="text-xs text-slate-600">{h.summary}</p>
                </div>
                <span className="text-[11px] font-mono text-slate-400 shrink-0">
                  {new Date(h.created_at).toLocaleString()}
                </span>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
