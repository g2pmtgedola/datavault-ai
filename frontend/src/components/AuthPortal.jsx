import React, { useState } from 'react';
import { ShieldCheck, Lock, Cpu, FileCheck2, ArrowRight, Sparkles } from 'lucide-react';
import { api, setToken } from '../api';

export default function AuthPortal({ onAuthSuccess }) {
  const [mode, setMode] = useState('login');
  const [email, setEmail] = useState('user@amanahsme.my');
  const [password, setPassword] = useState('User@1234!');
  const [fullName, setFullName] = useState('');
  const [orgName, setOrgName] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      const data =
        mode === 'login'
          ? await api.login(email, password)
          : await api.register({
              organization_name: orgName,
              full_name: fullName,
              email,
              password,
            });
      setToken(data.access_token);
      onAuthSuccess(data.user);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const quickFill = (demoEmail, demoPass) => {
    setMode('login');
    setEmail(demoEmail);
    setPassword(demoPass);
    setError('');
  };

  return (
    <div className="min-h-screen bg-gradient-to-br from-slate-50 via-sky-50/40 to-teal-50/50 flex items-center justify-center p-4 md:p-8">
      <div className="w-full max-w-5xl bg-white rounded-3xl shadow-xl shadow-slate-200/70 border border-slate-200/80 overflow-hidden grid grid-cols-1 lg:grid-cols-12">
        {/* Left Brand & Security Pillars */}
        <div className="lg:col-span-5 bg-gradient-to-br from-[#0F3D5E] via-[#124E78] to-[#0D9488] text-white p-8 md:p-10 flex flex-col justify-between">
          <div>
            <div className="inline-flex items-center gap-2.5 bg-white/10 backdrop-blur-sm px-3.5 py-1.5 rounded-full border border-white/20 text-xs font-semibold tracking-wide uppercase mb-6">
              <ShieldCheck className="w-4 h-4 text-teal-300" />
              SME Privacy & PDPA Defense
            </div>
            <h1 className="text-3xl font-extrabold tracking-tight mb-2">DATAVAULT AI</h1>
            <p className="text-sky-100 text-sm font-medium mb-6">
              “Before You Share, Scan with DATAVAULT AI.”
            </p>
            <p className="text-sky-100/85 text-sm leading-relaxed mb-8">
              Intelligent AI-powered privacy scanner for detecting, scoring, and permanently redacting sensitive customer & financial data in business documents.
            </p>

            <div className="space-y-4">
              <div className="flex items-start gap-3">
                <div className="p-2 rounded-xl bg-white/10 shrink-0">
                  <Cpu className="w-4 h-4 text-teal-300" />
                </div>
                <div>
                  <p className="text-sm font-semibold">AI NER + Malaysian Pattern Engine</p>
                  <p className="text-xs text-sky-100/75">MyKad validation, Luhn card checks, addresses, salaries & OCR</p>
                </div>
              </div>
              <div className="flex items-start gap-3">
                <div className="p-2 rounded-xl bg-white/10 shrink-0">
                  <Lock className="w-4 h-4 text-teal-300" />
                </div>
                <div>
                  <p className="text-sm font-semibold">AES-256-GCM + Argon2id + RBAC</p>
                  <p className="text-xs text-sky-100/75">Zero plaintext secrets in DB & strict multi-tenant isolation</p>
                </div>
              </div>
              <div className="flex items-start gap-3">
                <div className="p-2 rounded-xl bg-white/10 shrink-0">
                  <FileCheck2 className="w-4 h-4 text-teal-300" />
                </div>
                <div>
                  <p className="text-sm font-semibold">Verified Permanent PDF Redaction</p>
                  <p className="text-xs text-sky-100/75">Flattened output re-scanned to prove 0% copy-paste recovery</p>
                </div>
              </div>
            </div>
          </div>

          <div className="pt-8 mt-8 border-t border-white/15 text-xs text-sky-100/70">
            Aligned with Malaysia PDPA 2010 (Act 709) & 2024 Amendment Awareness
          </div>
        </div>

        {/* Right Form */}
        <div className="lg:col-span-7 p-8 md:p-10 flex flex-col justify-center">
          <div className="flex items-center gap-2 bg-slate-100 p-1 rounded-xl w-fit mb-6">
            <button
              type="button"
              onClick={() => { setMode('login'); setError(''); }}
              className={`px-4 py-2 rounded-lg text-sm font-semibold transition ${
                mode === 'login' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-500 hover:text-slate-800'
              }`}
            >
              Sign In
            </button>
            <button
              type="button"
              onClick={() => { setMode('register'); setError(''); }}
              className={`px-4 py-2 rounded-lg text-sm font-semibold transition ${
                mode === 'register' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-500 hover:text-slate-800'
              }`}
            >
              Register SME
            </button>
          </div>

          <h2 className="text-2xl font-bold text-slate-900 mb-1">
            {mode === 'login' ? 'Welcome back to DATAVAULT AI' : 'Create your SME Workspace'}
          </h2>
          <p className="text-sm text-slate-500 mb-6">
            {mode === 'login'
              ? 'Authenticate securely to scan and protect your organization documents.'
              : 'Isolated multi-tenant workspace with AES-256-GCM document encryption.'}
          </p>

          {error && (
            <div className="mb-4 px-4 py-3 rounded-xl bg-rose-50 border border-rose-200 text-rose-700 text-sm font-medium">
              {error}
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            {mode === 'register' && (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs font-semibold text-slate-600 uppercase tracking-wider mb-1.5">
                    Organization Name
                  </label>
                  <input
                    type="text"
                    required
                    value={orgName}
                    onChange={(e) => setOrgName(e.target.value)}
                    placeholder="e.g. Maju Jaya Sdn Bhd"
                    className="w-full px-3.5 py-2.5 rounded-xl border border-slate-200 focus:border-sky-500 focus:ring-2 focus:ring-sky-500/20 outline-none text-sm"
                  />
                </div>
                <div>
                  <label className="block text-xs font-semibold text-slate-600 uppercase tracking-wider mb-1.5">
                    Full Name
                  </label>
                  <input
                    type="text"
                    required
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    placeholder="e.g. Siti Aminah"
                    className="w-full px-3.5 py-2.5 rounded-xl border border-slate-200 focus:border-sky-500 focus:ring-2 focus:ring-sky-500/20 outline-none text-sm"
                  />
                </div>
              </div>
            )}

            <div>
              <label className="block text-xs font-semibold text-slate-600 uppercase tracking-wider mb-1.5">
                Work Email
              </label>
              <input
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="name@company.my"
                className="w-full px-3.5 py-2.5 rounded-xl border border-slate-200 focus:border-sky-500 focus:ring-2 focus:ring-sky-500/20 outline-none text-sm"
              />
            </div>

            <div>
              <label className="block text-xs font-semibold text-slate-600 uppercase tracking-wider mb-1.5">
                Password
              </label>
              <input
                type="password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="••••••••"
                className="w-full px-3.5 py-2.5 rounded-xl border border-slate-200 focus:border-sky-500 focus:ring-2 focus:ring-sky-500/20 outline-none text-sm"
              />
            </div>

            <button
              type="submit"
              disabled={loading}
              className="w-full py-3 px-4 rounded-xl bg-[#0F3D5E] hover:bg-[#0c314c] text-white font-semibold text-sm flex items-center justify-center gap-2 transition shadow-md shadow-sky-900/15 disabled:opacity-60 cursor-pointer"
            >
              {loading ? 'Authenticating...' : mode === 'login' ? 'Sign In Securely' : 'Create Encrypted Workspace'}
              <ArrowRight className="w-4 h-4" />
            </button>
          </form>

          {/* Demo Role Switcher */}
          <div className="mt-7 pt-5 border-t border-slate-100">
            <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-500 mb-2.5">
              <Sparkles className="w-3.5 h-3.5 text-sky-600" />
              Quick Demo Accounts (RBAC & Tenant Isolation):
            </div>
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                onClick={() => quickFill('user@amanahsme.my', 'User@1234!')}
                className="text-xs px-3 py-1.5 rounded-lg bg-sky-50 hover:bg-sky-100 text-sky-800 font-medium border border-sky-200/70 transition cursor-pointer"
              >
                Business User (Org 1)
              </button>
              <button
                type="button"
                onClick={() => quickFill('admin@amanahsme.my', 'Admin@1234!')}
                className="text-xs px-3 py-1.5 rounded-lg bg-teal-50 hover:bg-teal-100 text-teal-800 font-medium border border-teal-200/70 transition cursor-pointer"
              >
                System Admin (Org 1)
              </button>
              <button
                type="button"
                onClick={() => quickFill('ali@bintangniaga.my', 'User@1234!')}
                className="text-xs px-3 py-1.5 rounded-lg bg-slate-100 hover:bg-slate-200 text-slate-700 font-medium border border-slate-200 transition cursor-pointer"
              >
                Tenant 2 User (Org 2)
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
