import React, { useEffect, useState } from 'react';
import { User as UserIcon, Building2, ShieldCheck, Cpu } from 'lucide-react';
import { api } from '../api';

export default function SettingsView({ user }) {
  const [aiCfg, setAiCfg] = useState(null);

  useEffect(() => {
    api.getAssistantConfig().then(setAiCfg).catch(() => {});
  }, []);

  return (
    <div className="max-w-4xl space-y-6">
      <div className="bg-white rounded-2xl p-6 border border-slate-200/80 shadow-sm space-y-4">
        <h2 className="text-lg font-bold text-slate-900 flex items-center gap-2">
          <UserIcon className="w-5 h-5 text-sky-600" /> Profile & Organization Settings
        </h2>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-sm">
          <div className="p-4 rounded-xl bg-slate-50 border border-slate-200/70">
            <p className="text-xs font-bold uppercase text-slate-500">Full Name</p>
            <p className="font-bold text-slate-900 mt-1">{user.full_name}</p>
            <p className="text-xs text-slate-500 mt-0.5">{user.email}</p>
          </div>
          <div className="p-4 rounded-xl bg-slate-50 border border-slate-200/70">
            <p className="text-xs font-bold uppercase text-slate-500 flex items-center gap-1">
              <Building2 className="w-3.5 h-3.5" /> Organization (Tenant #{user.organization_id})
            </p>
            <p className="font-bold text-slate-900 mt-1">{user.organization_name}</p>
            <p className="text-xs text-sky-700 font-semibold uppercase mt-0.5">Role: {user.role}</p>
          </div>
        </div>
      </div>

      <div className="bg-white rounded-2xl p-6 border border-slate-200/80 shadow-sm space-y-3">
        <h3 className="text-base font-bold text-slate-900 flex items-center gap-2">
          <ShieldCheck className="w-5 h-5 text-emerald-600" /> Security & AI Configuration
        </h3>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
          <div className="p-3.5 rounded-xl bg-emerald-50/70 border border-emerald-200">
            <p className="font-bold text-emerald-900">Encryption At Rest</p>
            <p className="text-emerald-800 mt-0.5">AES-256-GCM (Keys stored outside source code in .keys/)</p>
          </div>
          <div className="p-3.5 rounded-xl bg-sky-50/70 border border-sky-200">
            <p className="font-bold text-sky-900">Authentication & Session</p>
            <p className="text-sky-800 mt-0.5">Argon2id Password Hashing + JWT with JTI Revocation</p>
          </div>
          <div className="p-3.5 rounded-xl bg-indigo-50/70 border border-indigo-200 md:col-span-2">
            <p className="font-bold text-indigo-900 flex items-center gap-1.5">
              <Cpu className="w-3.5 h-3.5" /> AI Privacy Assistant Provider
            </p>
            <p className="text-indigo-800 mt-0.5">
              Mode: <span className="font-mono font-bold">{aiCfg?.provider_mode || 'local_grounded_engine'}</span> ({aiCfg?.provider_name || 'DataVault Grounded Privacy Intelligence'}). Optional external LLM keys can be configured via environment variable <code className="font-mono">DATAVAULT_LLM_API_KEY</code>.
            </p>
          </div>
        </div>
      </div>
    </div>
  );
}
