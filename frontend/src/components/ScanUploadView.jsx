import React, { useRef, useState } from 'react';
import {
  UploadCloud,
  FileCheck,
  Shield,
  ScanSearch,
  CheckCircle2,
  AlertTriangle,
  Loader2,
  FileText,
} from 'lucide-react';
import { api } from '../api';

const PIPELINE_STEPS = [
  { id: 1, title: 'Upload & Validate', desc: 'Magic-byte + AES-256-GCM' },
  { id: 2, title: 'OCR / Extract', desc: 'PyMuPDF / Windows OCR' },
  { id: 3, title: 'AI NER & Patterns', desc: 'MyKad, Bank, Address, Email' },
  { id: 4, title: 'Risk Scoring', desc: 'Weighted PDPA Risk Engine' },
];

export default function ScanUploadView({ onScanComplete }) {
  const inputRef = useRef(null);
  const [file, setFile] = useState(null);
  const [dragging, setDragging] = useState(false);
  const [step, setStep] = useState(0);
  const [statusMsg, setStatusMsg] = useState('');
  const [error, setError] = useState('');
  const [processing, setProcessing] = useState(false);

  const handleFilePick = (picked) => {
    if (!picked) return;
    setError('');
    setFile(picked);
  };

  const handleStartScan = async () => {
    if (!file) return;
    setError('');
    setProcessing(true);
    try {
      setStep(1);
      setStatusMsg('Validating magic bytes & encrypting document with AES-256-GCM...');
      const uploaded = await api.uploadDocument(file);

      setStep(2);
      setStatusMsg('Extracting text layer & running OCR preprocessing...');
      await new Promise((r) => setTimeout(r, 350));

      setStep(3);
      setStatusMsg('Running AI NER, Malaysian IC/Luhn validation & Risk Score engine...');
      const scanResult = await api.scanDocument(uploaded.document_id);

      setStep(4);
      setStatusMsg('Scan complete! Opening Redaction & Review Studio...');
      await new Promise((r) => setTimeout(r, 400));
      onScanComplete(scanResult.scan_id);
    } catch (err) {
      setError(err.message);
      setStep(0);
    } finally {
      setProcessing(false);
    }
  };

  return (
    <div className="max-w-4xl mx-auto space-y-6">
      <div className="bg-white rounded-2xl p-6 md:p-8 border border-slate-200/80 shadow-sm">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 mb-6">
          <div>
            <h2 className="text-xl font-bold text-slate-900">AI Privacy Document Scanner</h2>
            <p className="text-sm text-slate-500 mt-1">
              Upload a business document to detect sensitive PII/financial data before sharing.
            </p>
          </div>
          <div className="inline-flex items-center gap-2 px-3 py-1.5 rounded-xl bg-teal-50 text-teal-800 border border-teal-200 text-xs font-semibold">
            <Shield className="w-4 h-4" />
            AES-256-GCM Encrypted Upload
          </div>
        </div>

        {/* Pipeline Stepper */}
        <div className="grid grid-cols-2 md:grid-cols-4 gap-3 mb-8">
          {PIPELINE_STEPS.map((s) => {
            const active = step === s.id;
            const done = step > s.id;
            return (
              <div
                key={s.id}
                className={`p-3.5 rounded-xl border transition ${
                  done
                    ? 'bg-emerald-50/70 border-emerald-200'
                    : active
                    ? 'bg-sky-50 border-sky-300 ring-2 ring-sky-500/20'
                    : 'bg-slate-50 border-slate-200/80'
                }`}
              >
                <div className="flex items-center gap-2 mb-1">
                  {done ? (
                    <CheckCircle2 className="w-4 h-4 text-emerald-600" />
                  ) : active ? (
                    <Loader2 className="w-4 h-4 text-sky-600 animate-spin" />
                  ) : (
                    <span className="w-5 h-5 rounded-full bg-slate-200 text-slate-600 text-xs font-bold flex items-center justify-center">
                      {s.id}
                    </span>
                  )}
                  <span className="text-xs font-bold text-slate-800">{s.title}</span>
                </div>
                <p className="text-[11px] text-slate-500">{s.desc}</p>
              </div>
            );
          })}
        </div>

        {/* Dropzone */}
        <div
          onDragOver={(e) => { e.preventDefault(); setDragging(true); }}
          onDragLeave={() => setDragging(false)}
          onDrop={(e) => {
            e.preventDefault();
            setDragging(false);
            handleFilePick(e.dataTransfer.files?.[0]);
          }}
          onClick={() => !processing && inputRef.current?.click()}
          className={`border-2 border-dashed rounded-2xl p-10 text-center transition cursor-pointer ${
            dragging
              ? 'border-sky-500 bg-sky-50/60'
              : file
              ? 'border-teal-400 bg-teal-50/30'
              : 'border-slate-300 hover:border-sky-400 hover:bg-slate-50/70'
          }`}
        >
          <input
            ref={inputRef}
            type="file"
            accept=".pdf,.docx,.jpg,.jpeg,.png"
            className="hidden"
            onChange={(e) => handleFilePick(e.target.files?.[0])}
          />

          {file ? (
            <div className="flex flex-col items-center">
              <div className="w-14 h-14 rounded-2xl bg-teal-100 text-teal-700 flex items-center justify-center mb-3">
                <FileCheck className="w-7 h-7" />
              </div>
              <p className="text-base font-bold text-slate-900">{file.name}</p>
              <p className="text-xs text-slate-500 mt-1">
                {(file.size / 1024).toFixed(1)} KB • Ready for AI Privacy Scan
              </p>
              {!processing && (
                <span className="mt-3 text-xs font-semibold text-sky-700 underline">
                  Click to choose a different file
                </span>
              )}
            </div>
          ) : (
            <div className="flex flex-col items-center">
              <div className="w-14 h-14 rounded-2xl bg-sky-50 text-sky-600 flex items-center justify-center mb-3">
                <UploadCloud className="w-7 h-7" />
              </div>
              <p className="text-base font-bold text-slate-800">
                Drag & drop your business document here
              </p>
              <p className="text-sm text-slate-500 mt-1">
                or <span className="text-sky-700 font-semibold">browse files</span> from your computer
              </p>
              <div className="mt-4 flex flex-wrap justify-center gap-2 text-xs text-slate-500">
                <span className="px-2.5 py-1 rounded-lg bg-slate-100 font-mono">PDF</span>
                <span className="px-2.5 py-1 rounded-lg bg-slate-100 font-mono">DOCX</span>
                <span className="px-2.5 py-1 rounded-lg bg-slate-100 font-mono">JPG / PNG</span>
                <span className="px-2.5 py-1 rounded-lg bg-slate-100">Max 15 MB</span>
              </div>
            </div>
          )}
        </div>

        {error && (
          <div className="mt-4 p-4 rounded-xl bg-rose-50 border border-rose-200 text-rose-700 text-sm flex items-start gap-2.5">
            <AlertTriangle className="w-5 h-5 shrink-0 mt-0.5" />
            <div>
              <p className="font-bold">Security / Validation Blocked</p>
              <p>{error}</p>
            </div>
          </div>
        )}

        {processing && (
          <div className="mt-5 p-4 rounded-xl bg-sky-50 border border-sky-200 text-sky-900 text-sm flex items-center gap-3">
            <Loader2 className="w-5 h-5 text-sky-600 animate-spin shrink-0" />
            <span className="font-medium">{statusMsg}</span>
          </div>
        )}

        <div className="mt-6 flex items-center justify-between">
          <div className="flex items-center gap-2 text-xs text-slate-500">
            <FileText className="w-4 h-4 text-slate-400" />
            Executables (.exe) and spoofed extensions are automatically rejected & logged.
          </div>
          <button
            type="button"
            disabled={!file || processing}
            onClick={handleStartScan}
            className="px-6 py-3 rounded-xl bg-[#0F3D5E] hover:bg-[#0c314c] text-white font-bold text-sm inline-flex items-center gap-2 shadow-md shadow-sky-900/15 disabled:opacity-50 transition cursor-pointer"
          >
            <ScanSearch className="w-4 h-4" />
            {processing ? 'Scanning...' : 'Run AI Privacy Scan'}
          </button>
        </div>
      </div>
    </div>
  );
}
