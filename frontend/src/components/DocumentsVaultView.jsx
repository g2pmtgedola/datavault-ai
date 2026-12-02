import React, { useEffect, useState } from 'react';
import { Trash2, ScanSearch, Download, Eye, Lock, RefreshCw } from 'lucide-react';
import { api } from '../api';
import { RiskBadge } from './DashboardView';

export default function DocumentsVaultView({ onOpenScan }) {
  const [docs, setDocs] = useState([]);
  const [loading, setLoading] = useState(true);

  const loadDocs = () => {
    setLoading(true);
    api.listDocuments()
      .then((res) => setDocs(res.documents || []))
      .catch(() => {})
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    loadDocs();
  }, []);

  const handleRescan = async (docId) => {
    const res = await api.scanDocument(docId);
    onOpenScan(res.scan_id);
  };

  const handleDelete = async (docId, name) => {
    if (!window.confirm(`Permanently delete "${name}" and its encrypted artifacts?`)) return;
    await api.deleteDocument(docId);
    loadDocs();
  };

  return (
    <div className="bg-white rounded-2xl border border-slate-200/80 shadow-sm overflow-hidden">
      <div className="px-6 py-4 border-b border-slate-100 flex items-center justify-between">
        <div>
          <h2 className="text-lg font-bold text-slate-900">Encrypted Document Vault</h2>
          <p className="text-xs text-slate-500 flex items-center gap-1 mt-0.5">
            <Lock className="w-3.5 h-3.5 text-teal-600" />
            All documents are stored with AES-256-GCM encryption at rest & strict tenant isolation.
          </p>
        </div>
        <button
          onClick={loadDocs}
          className="p-2 rounded-xl border border-slate-200 hover:bg-slate-50 text-slate-600 cursor-pointer"
          title="Refresh"
        >
          <RefreshCw className="w-4 h-4" />
        </button>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full text-left text-sm">
          <thead className="bg-slate-50 text-xs font-semibold text-slate-500 uppercase tracking-wider">
            <tr>
              <th className="px-6 py-3">File Name</th>
              <th className="px-6 py-3">Format & Size</th>
              <th className="px-6 py-3">Risk Level</th>
              <th className="px-6 py-3">Status</th>
              <th className="px-6 py-3 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {loading ? (
              <tr>
                <td colSpan={5} className="px-6 py-8 text-center text-slate-400">
                  Loading encrypted vault...
                </td>
              </tr>
            ) : docs.length === 0 ? (
              <tr>
                <td colSpan={5} className="px-6 py-10 text-center text-slate-400">
                  Your organization vault is empty. Upload a document to begin.
                </td>
              </tr>
            ) : (
              docs.map((d) => (
                <tr key={d.document_id} className="hover:bg-slate-50/70">
                  <td className="px-6 py-3.5 font-semibold text-slate-900">{d.file_name}</td>
                  <td className="px-6 py-3.5 text-xs text-slate-600 font-mono">
                    {d.file_type} • {(d.file_size / 1024).toFixed(1)} KB
                  </td>
                  <td className="px-6 py-3.5">
                    {d.risk_level ? <RiskBadge level={d.risk_level} score={d.risk_score} /> : <span className="text-xs text-slate-400">Not scanned</span>}
                  </td>
                  <td className="px-6 py-3.5">
                    <span className={`text-xs font-semibold px-2.5 py-1 rounded-full ${
                      d.status === 'Masked' ? 'bg-teal-50 text-teal-700' : 'bg-sky-50 text-sky-700'
                    }`}>
                      {d.status}
                    </span>
                  </td>
                  <td className="px-6 py-3.5 text-right space-x-2">
                    {d.latest_scan_id ? (
                      <button
                        onClick={() => onOpenScan(d.latest_scan_id)}
                        className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-sky-50 hover:bg-sky-100 text-sky-800 text-xs font-semibold cursor-pointer"
                      >
                        <Eye className="w-3.5 h-3.5" /> Inspect
                      </button>
                    ) : (
                      <button
                        onClick={() => handleRescan(d.document_id)}
                        className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-sky-50 hover:bg-sky-100 text-sky-800 text-xs font-semibold cursor-pointer"
                      >
                        <ScanSearch className="w-3.5 h-3.5" /> Scan
                      </button>
                    )}

                    {d.latest_masked_id && (
                      <button
                        onClick={() =>
                          api.downloadFile(
                            `/api/masked/${d.latest_masked_id}/download`,
                            `${d.file_name.replace(/\.[^.]+$/, '')}_MASKED.pdf`
                          )
                        }
                        className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-emerald-50 hover:bg-emerald-100 text-emerald-800 text-xs font-semibold cursor-pointer"
                      >
                        <Download className="w-3.5 h-3.5" /> Masked PDF
                      </button>
                    )}

                    <button
                      onClick={() => handleDelete(d.document_id, d.file_name)}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-rose-50 hover:bg-rose-100 text-rose-700 text-xs font-semibold cursor-pointer"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
