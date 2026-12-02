import React, { useEffect, useRef, useState } from 'react';
import { UploadCloud, Files, Trash2, Play, Download, Loader2, Eye } from 'lucide-react';
import { api } from '../api';
import { RiskBadge } from './DashboardView';

export default function BulkScannerView({ onOpenScan }) {
  const inputRef = useRef(null);
  const [selectedFiles, setSelectedFiles] = useState([]);
  const [activeBatch, setActiveBatch] = useState(null);
  const [batches, setBatches] = useState([]);
  const [riskFilter, setRiskFilter] = useState('ALL');
  const [submitting, setSubmitting] = useState(false);

  const loadBatches = () => {
    api.listBatches().then((r) => setBatches(r.batches || [])).catch(() => {});
  };

  useEffect(() => {
    loadBatches();
  }, []);

  useEffect(() => {
    if (!activeBatch || activeBatch.status !== 'Processing') return;
    const timer = setInterval(async () => {
      const updated = await api.getBatchDetails(activeBatch.batch_id);
      setActiveBatch(updated);
      if (updated.status !== 'Processing') {
        loadBatches();
      }
    }, 1200);
    return () => clearInterval(timer);
  }, [activeBatch]);

  const handleAddFiles = (fileList) => {
    const arr = Array.from(fileList || []);
    setSelectedFiles((prev) => [...prev, ...arr]);
  };

  const handleScanAll = async () => {
    if (selectedFiles.length === 0) return;
    setSubmitting(true);
    try {
      const started = await api.startBulkScan(selectedFiles);
      setSelectedFiles([]);
      const details = await api.getBatchDetails(started.batch_id);
      setActiveBatch(details);
      loadBatches();
    } finally {
      setSubmitting(false);
    }
  };

  const filteredItems = (activeBatch?.items || []).filter((i) => {
    if (riskFilter === 'ALL') return true;
    return i.risk_level === riskFilter;
  });

  const progressPct = activeBatch
    ? Math.round(((activeBatch.completed_files + activeBatch.failed_files) / Math.max(activeBatch.total_files, 1)) * 100)
    : 0;

  return (
    <div className="space-y-6">
      {/* Upload Queue */}
      <div className="bg-white rounded-2xl p-6 border border-slate-200/80 shadow-sm space-y-5">
        <div>
          <h2 className="text-lg font-bold text-slate-900 flex items-center gap-2">
            <Files className="w-5 h-5 text-sky-600" />
            Bulk Document Scanner
          </h2>
          <p className="text-xs text-slate-500 mt-0.5">
            Upload and scan multiple PDF, JPG, or PNG documents asynchronously in one batch operation.
          </p>
        </div>

        <div
          onDragOver={(e) => e.preventDefault()}
          onDrop={(e) => { e.preventDefault(); handleAddFiles(e.dataTransfer.files); }}
          onClick={() => inputRef.current?.click()}
          className="border-2 border-dashed border-slate-300 hover:border-sky-400 rounded-2xl p-8 text-center cursor-pointer transition bg-slate-50/50"
        >
          <input
            ref={inputRef}
            type="file"
            multiple
            accept=".pdf,.docx,.jpg,.jpeg,.png"
            className="hidden"
            onChange={(e) => handleAddFiles(e.target.files)}
          />
          <UploadCloud className="w-8 h-8 text-sky-600 mx-auto mb-2" />
          <p className="text-sm font-bold text-slate-800">Drop multiple files here or click to select</p>
          <p className="text-xs text-slate-500 mt-1">Each file is validated, encrypted, and scanned independently</p>
        </div>

        {selectedFiles.length > 0 && (
          <div className="space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-xs font-bold text-slate-700">{selectedFiles.length} file(s) queued</span>
              <button
                onClick={handleScanAll}
                disabled={submitting}
                className="px-5 py-2.5 rounded-xl bg-[#0F3D5E] hover:bg-[#0c314c] text-white text-sm font-bold inline-flex items-center gap-2 cursor-pointer"
              >
                <Play className="w-4 h-4" />
                {submitting ? 'Starting Batch...' : 'Scan All Documents'}
              </button>
            </div>
            <div className="divide-y divide-slate-100 border border-slate-200 rounded-xl overflow-hidden">
              {selectedFiles.map((f, idx) => (
                <div key={idx} className="px-4 py-2.5 flex items-center justify-between text-xs bg-white">
                  <span className="font-semibold text-slate-800">{f.name} ({(f.size / 1024).toFixed(1)} KB)</span>
                  <button
                    onClick={() => setSelectedFiles((prev) => prev.filter((_, i) => i !== idx))}
                    className="text-rose-600 hover:text-rose-800 cursor-pointer"
                  >
                    <Trash2 className="w-4 h-4" />
                  </button>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>

      {/* Active Batch Results */}
      {activeBatch && (
        <div className="bg-white rounded-2xl p-6 border border-slate-200/80 shadow-sm space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="text-base font-bold text-slate-900 flex items-center gap-2">
                Batch #{activeBatch.batch_id}
                {activeBatch.status === 'Processing' && <Loader2 className="w-4 h-4 animate-spin text-sky-600" />}
              </h3>
              <p className="text-xs text-slate-500">
                Completed: {activeBatch.completed_files}/{activeBatch.total_files} • Failed: {activeBatch.failed_files} • High/Critical Risk: {activeBatch.high_risk_files}
              </p>
            </div>

            <div className="flex items-center gap-2">
              <select
                value={riskFilter}
                onChange={(e) => setRiskFilter(e.target.value)}
                className="px-3 py-1.5 rounded-xl border border-slate-200 text-xs font-semibold bg-white"
              >
                <option value="ALL">All Risk Levels</option>
                <option value="Critical">Critical</option>
                <option value="High">High</option>
                <option value="Medium">Medium</option>
                <option value="Low">Low</option>
              </select>
              <button
                onClick={() => api.downloadFile(`/api/bulk/batches/${activeBatch.batch_id}/report`, `DataVault_Bulk_Batch_${activeBatch.batch_id}.pdf`)}
                className="px-3.5 py-1.5 rounded-xl bg-teal-600 text-white text-xs font-bold inline-flex items-center gap-1.5 cursor-pointer"
              >
                <Download className="w-3.5 h-3.5" /> Batch PDF Report
              </button>
            </div>
          </div>

          <div className="w-full h-2.5 bg-slate-100 rounded-full overflow-hidden">
            <div className="h-full bg-[#0F3D5E] transition-all" style={{ width: `${progressPct}%` }} />
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="bg-slate-50 text-xs text-slate-500 uppercase font-semibold">
                <tr>
                  <th className="px-4 py-2.5">Document</th>
                  <th className="px-4 py-2.5">Risk Level</th>
                  <th className="px-4 py-2.5">Detections</th>
                  <th className="px-4 py-2.5">Status</th>
                  <th className="px-4 py-2.5 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {filteredItems.map((item) => (
                  <tr key={item.item_id}>
                    <td className="px-4 py-3 font-semibold text-slate-900">{item.file_name}</td>
                    <td className="px-4 py-3">
                      {item.risk_level ? <RiskBadge level={item.risk_level} score={item.risk_score} /> : '-'}
                    </td>
                    <td className="px-4 py-3 text-xs">{item.total_detected}</td>
                    <td className="px-4 py-3">
                      <span className={`text-xs font-semibold px-2.5 py-0.5 rounded-full ${
                        item.status === 'Completed' ? 'bg-emerald-50 text-emerald-700'
                        : item.status === 'Failed' ? 'bg-rose-50 text-rose-700'
                        : 'bg-sky-50 text-sky-700'
                      }`}>
                        {item.status}
                      </span>
                      {item.error_message && <p className="text-[11px] text-rose-600 mt-0.5">{item.error_message}</p>}
                    </td>
                    <td className="px-4 py-3 text-right">
                      {item.scan_id && (
                        <button
                          onClick={() => onOpenScan(item.scan_id)}
                          className="px-2.5 py-1 rounded-lg bg-sky-50 text-sky-800 text-xs font-semibold inline-flex items-center gap-1 cursor-pointer"
                        >
                          <Eye className="w-3.5 h-3.5" /> Inspect & Mask
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Previous Batches */}
      {batches.length > 0 && (
        <div className="bg-white rounded-2xl p-5 border border-slate-200/80 shadow-sm">
          <h3 className="text-xs font-bold uppercase text-slate-500 mb-3">Recent Batch Jobs</h3>
          <div className="flex flex-wrap gap-2">
            {batches.map((b) => (
              <button
                key={b.batch_id}
                onClick={async () => setActiveBatch(await api.getBatchDetails(b.batch_id))}
                className="px-3 py-2 rounded-xl border border-slate-200 hover:bg-slate-50 text-xs font-semibold text-slate-700 cursor-pointer"
              >
                Batch #{b.batch_id} • {b.completed_files}/{b.total_files} OK ({b.status})
              </button>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
