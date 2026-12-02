import React, { useEffect, useState } from 'react';
import {
  FileText,
  ShieldAlert,
  ShieldCheck,
  ScanSearch,
  ArrowUpRight,
  Lock,
  Sparkles,
} from 'lucide-react';
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  Cell,
  PieChart,
  Pie,
} from 'recharts';
import { api } from '../api';

const RISK_COLORS = {
  Low: '#10b981',
  Medium: '#f59e0b',
  High: '#f97316',
  Critical: '#e11d48',
};

const CAT_COLORS = ['#0f3d5e', '#0284c7', '#0d9488', '#6366f1', '#f59e0b', '#ec4899'];

export function RiskBadge({ level, score }) {
  const styles = {
    Low: 'bg-emerald-50 text-emerald-700 border-emerald-200',
    Medium: 'bg-amber-50 text-amber-700 border-amber-200',
    High: 'bg-orange-50 text-orange-700 border-orange-200',
    Critical: 'bg-rose-50 text-rose-700 border-rose-200',
  };
  return (
    <span className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-semibold border ${styles[level] || styles.Low}`}>
      <span className="w-1.5 h-1.5 rounded-full bg-current" />
      {level}{score !== undefined ? ` (${score})` : ''}
    </span>
  );
}

export default function DashboardView({ user, onOpenScan, onGoToScanUpload }) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api.dashboard()
      .then(setData)
      .catch(() => {})
      .finally(() => setLoading(false));
  }, []);

  if (loading) {
    return (
      <div className="grid grid-cols-1 md:grid-cols-4 gap-5 animate-pulse">
        {[...Array(4)].map((_, i) => (
          <div key={i} className="h-32 bg-white rounded-2xl border border-slate-200" />
        ))}
      </div>
    );
  }

  const kpis = data?.kpis || {};
  const cards = [
    {
      label: 'Total Documents',
      value: kpis.total_documents_uploaded ?? 0,
      sub: `${kpis.total_documents_scanned ?? 0} scanned with AI`,
      icon: FileText,
      accent: 'text-sky-600 bg-sky-50',
    },
    {
      label: 'High & Critical Risk',
      value: `${kpis.high_risk_documents ?? 0} / ${kpis.critical_risk_documents ?? 0}`,
      sub: `${kpis.sensitive_information_detected ?? 0} sensitive entities`,
      icon: ShieldAlert,
      accent: 'text-rose-600 bg-rose-50',
    },
    {
      label: 'Protected Documents',
      value: kpis.masked_documents ?? 0,
      sub: `Avg Risk Score: ${kpis.average_risk_score ?? 0}/100`,
      icon: ShieldCheck,
      accent: 'text-emerald-600 bg-emerald-50',
    },
    {
      label: 'Active Sharing Links',
      value: kpis.active_sharing_links ?? 0,
      sub: 'Zero-trust external shares',
      icon: ScanSearch,
      accent: 'text-indigo-600 bg-indigo-50',
    },
  ];

  return (
    <div className="space-y-6">
      {/* Welcome Banner */}
      <div className="bg-gradient-to-r from-[#0F3D5E] to-[#0D9488] rounded-2xl p-6 text-white flex flex-col md:flex-row md:items-center justify-between gap-4 shadow-md shadow-sky-900/10">
        <div>
          <div className="inline-flex items-center gap-1.5 text-xs font-semibold bg-white/15 px-3 py-1 rounded-full mb-2">
            <Lock className="w-3.5 h-3.5 text-teal-200" />
            Tenant Isolated: {user.organization_name}
          </div>
          <h2 className="text-xl md:text-2xl font-bold">Privacy & Document Security Overview</h2>
          <p className="text-sky-100 text-sm mt-0.5">
            Scan business documents with AI NER & OCR before sharing externally.
          </p>
        </div>
        <button
          onClick={onGoToScanUpload}
          className="px-5 py-2.5 rounded-xl bg-white text-[#0F3D5E] font-bold text-sm hover:bg-sky-50 transition shadow-sm inline-flex items-center gap-2 shrink-0 cursor-pointer"
        >
          <Sparkles className="w-4 h-4 text-teal-600" />
          Scan New Document
        </button>
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-5">
        {cards.map((c) => {
          const Icon = c.icon;
          return (
            <div key={c.label} className="bg-white rounded-2xl p-5 border border-slate-200/80 shadow-sm hover:shadow-md transition">
              <div className="flex items-start justify-between">
                <div>
                  <p className="text-xs font-semibold text-slate-500 uppercase tracking-wider">{c.label}</p>
                  <p className="text-3xl font-extrabold text-slate-900 mt-2">{c.value}</p>
                </div>
                <div className={`p-3 rounded-xl ${c.accent}`}>
                  <Icon className="w-5 h-5" />
                </div>
              </div>
              <p className="text-xs text-slate-500 mt-3 font-medium">{c.sub}</p>
            </div>
          );
        })}
      </div>

      {/* Charts */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-7 bg-white rounded-2xl p-6 border border-slate-200/80 shadow-sm">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h3 className="text-base font-bold text-slate-900">Sensitive Data by Category</h3>
              <p className="text-xs text-slate-500">AI NER + Pattern detections across scanned documents</p>
            </div>
          </div>
          <div className="h-64">
            {data?.category_totals?.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={data.category_totals} layout="vertical" margin={{ left: 20, right: 20 }}>
                  <XAxis type="number" allowDecimals={false} tick={{ fontSize: 12, fill: '#64748b' }} />
                  <YAxis type="category" dataKey="category" width={145} tick={{ fontSize: 12, fill: '#334155', fontWeight: 600 }} />
                  <Tooltip contentStyle={{ borderRadius: 12, border: '1px solid #e2e8f0' }} />
                  <Bar dataKey="count" radius={[0, 8, 8, 0]} barSize={22}>
                    {data.category_totals.map((_, idx) => (
                      <Cell key={idx} fill={CAT_COLORS[idx % CAT_COLORS.length]} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            ) : (
              <div className="h-full flex flex-col items-center justify-center text-slate-400 text-sm">
                <ScanSearch className="w-8 h-8 mb-2 opacity-50" />
                No scans yet. Upload a document to see AI category analytics.
              </div>
            )}
          </div>
        </div>

        <div className="lg:col-span-5 bg-white rounded-2xl p-6 border border-slate-200/80 shadow-sm">
          <h3 className="text-base font-bold text-slate-900 mb-1">Privacy Risk Distribution</h3>
          <p className="text-xs text-slate-500 mb-4">Document severity classification (Low – Critical)</p>
          <div className="h-64">
            {data?.risk_distribution?.some((r) => r.count > 0) ? (
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={data.risk_distribution.filter((r) => r.count > 0)}
                    dataKey="count"
                    nameKey="level"
                    cx="50%"
                    cy="50%"
                    innerRadius={52}
                    outerRadius={84}
                    paddingAngle={4}
                  >
                    {data.risk_distribution
                      .filter((r) => r.count > 0)
                      .map((entry) => (
                        <Cell key={entry.level} fill={RISK_COLORS[entry.level] || '#0284c7'} />
                      ))}
                  </Pie>
                  <Tooltip contentStyle={{ borderRadius: 12, border: '1px solid #e2e8f0' }} />
                </PieChart>
              </ResponsiveContainer>
            ) : (
              <div className="h-full flex flex-col items-center justify-center text-slate-400 text-sm">
                <ShieldCheck className="w-8 h-8 mb-2 opacity-50" />
                Risk distribution will appear after your first scan.
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Recent Scanning Activity */}
      <div className="bg-white rounded-2xl border border-slate-200/80 shadow-sm overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-100 flex items-center justify-between">
          <div>
            <h3 className="text-base font-bold text-slate-900">Recent Scanning Activity</h3>
            <p className="text-xs text-slate-500">Click any scan to review detections or generate a masked PDF</p>
          </div>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="bg-slate-50 text-xs font-semibold text-slate-500 uppercase tracking-wider">
              <tr>
                <th className="px-6 py-3">Document</th>
                <th className="px-6 py-3">Type</th>
                <th className="px-6 py-3">Detections</th>
                <th className="px-6 py-3">Risk Score</th>
                <th className="px-6 py-3">Status</th>
                <th className="px-6 py-3 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {data?.recent_scans?.length > 0 ? (
                data.recent_scans.map((s) => (
                  <tr key={s.scan_id} className="hover:bg-slate-50/80 transition">
                    <td className="px-6 py-3.5 font-semibold text-slate-900">{s.file_name}</td>
                    <td className="px-6 py-3.5">
                      <span className="px-2 py-0.5 rounded bg-slate-100 text-slate-700 font-mono text-xs">{s.file_type}</span>
                    </td>
                    <td className="px-6 py-3.5 font-medium text-slate-700">{s.total_detected} items</td>
                    <td className="px-6 py-3.5">
                      <RiskBadge level={s.risk_level} score={s.risk_score} />
                    </td>
                    <td className="px-6 py-3.5">
                      <span className={`text-xs font-semibold px-2.5 py-1 rounded-full ${
                        s.status === 'Masked' ? 'bg-teal-50 text-teal-700' : 'bg-sky-50 text-sky-700'
                      }`}>
                        {s.status}
                      </span>
                    </td>
                    <td className="px-6 py-3.5 text-right">
                      <button
                        onClick={() => onOpenScan(s.scan_id)}
                        className="inline-flex items-center gap-1 text-xs font-semibold text-sky-700 hover:text-sky-900 cursor-pointer"
                      >
                        Review & Mask <ArrowUpRight className="w-3.5 h-3.5" />
                      </button>
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={6} className="px-6 py-10 text-center text-slate-400">
                    No scanning activity yet. Start by uploading a PDF, DOCX, JPG, or PNG document.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
      {/* Recent Security Activities */}
      <div className="bg-white rounded-2xl border border-slate-200/80 shadow-sm overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-100">
          <h3 className="text-base font-bold text-slate-900">Recent Security Activities</h3>
          <p className="text-xs text-slate-500">Organization-scoped security & privacy events</p>
        </div>
        <div className="divide-y divide-slate-100">
          {data?.recent_security_activities?.length > 0 ? (
            data.recent_security_activities.map((a) => (
              <div key={a.log_id} className="px-6 py-3 flex items-center justify-between text-xs">
                <div>
                  <span className="font-mono font-bold text-sky-800 mr-2">{a.action}</span>
                  <span className="text-slate-600">{a.details}</span>
                </div>
                <span className="font-mono text-slate-400 shrink-0">
                  {new Date(a.created_at).toLocaleString()}
                </span>
              </div>
            ))
          ) : (
            <div className="px-6 py-6 text-center text-xs text-slate-400">No security events recorded yet.</div>
          )}
        </div>
      </div>
    </div>
  );
}
