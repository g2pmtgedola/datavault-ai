import React, { useEffect, useState } from 'react';
import {
  LayoutDashboard,
  ScanSearch,
  FolderLock,
  ShieldAlert,
  LogOut,
  ShieldCheck,
  Lock,
  Menu,
  X,
  FolderKanban,
  Files,
  Sparkles,
  GitCompare,
  Share2,
  Bot,
  Settings,
} from 'lucide-react';
import { api, getToken, setToken } from './api';
import AuthPortal from './components/AuthPortal';
import DashboardView from './components/DashboardView';
import ScanUploadView from './components/ScanUploadView';
import ScanResultView from './components/ScanResultView';
import DocumentsVaultView from './components/DocumentsVaultView';
import AdminSecurityView from './components/AdminSecurityView';
import DocumentLibraryView from './components/DocumentLibraryView';
import RiskAdvisorView from './components/RiskAdvisorView';
import SecureSharingView from './components/SecureSharingView';
import PublicSharePage from './components/PublicSharePage';
import BulkScannerView from './components/BulkScannerView';
import VersionCompareView from './components/VersionCompareView';
import PrivacyAssistantView from './components/PrivacyAssistantView';
import SettingsView from './components/SettingsView';

export default function App() {
  const shareToken = new URLSearchParams(window.location.search).get('share');

  const [user, setUser] = useState(null);
  const [booting, setBooting] = useState(!shareToken);
  const [view, setView] = useState('dashboard');
  const [activeScanId, setActiveScanId] = useState(null);
  const [selectedDocId, setSelectedDocId] = useState(null);
  const [mobileMenu, setMobileMenu] = useState(false);

  useEffect(() => {
    if (shareToken) return;
    const token = getToken();
    if (!token) {
      setBooting(false);
      return;
    }
    api.me()
      .then(setUser)
      .catch(() => setToken(null))
      .finally(() => setBooting(false));
  }, [shareToken]);

  if (shareToken) {
    return <PublicSharePage shareToken={shareToken} />;
  }

  const handleLogout = async () => {
    try {
      await api.logout();
    } catch {
      // ignore
    }
    setToken(null);
    setUser(null);
    setView('dashboard');
  };

  const openScan = (scanId) => {
    setActiveScanId(scanId);
    setView('result');
    setMobileMenu(false);
  };

  const openCompare = (docId) => {
    setSelectedDocId(docId);
    setView('compare');
    setMobileMenu(false);
  };

  const openShare = (docId) => {
    setSelectedDocId(docId);
    setView('sharing');
    setMobileMenu(false);
  };

  if (booting) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-slate-50 text-slate-500 text-sm font-medium">
        Initializing DATAVAULT AI Security Context...
      </div>
    );
  }

  if (!user) {
    return <AuthPortal onAuthSuccess={(u) => { setUser(u); setView('dashboard'); }} />;
  }

  const navGroups = [
    {
      title: 'DASHBOARD',
      items: [{ id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard }],
    },
    {
      title: 'DOCUMENT INTELLIGENCE',
      items: [
        { id: 'library', label: 'Document Library', icon: FolderKanban },
        { id: 'scan', label: 'AI Privacy Scanner', icon: ScanSearch },
        { id: 'bulk', label: 'Bulk Scanner', icon: Files },
        { id: 'advisor', label: 'Risk Advisor', icon: Sparkles },
        { id: 'compare', label: 'Version Comparison', icon: GitCompare },
      ],
    },
    {
      title: 'DATA PROTECTION',
      items: [
        { id: 'vault', label: 'Smart Data Masking', icon: FolderLock },
        { id: 'sharing', label: 'Secure Sharing', icon: Share2 },
      ],
    },
    {
      title: 'AI ASSISTANT',
      items: [{ id: 'assistant', label: 'Privacy Assistant', icon: Bot }],
    },
    ...(user.role === 'admin'
      ? [
          {
            title: 'SECURITY',
            items: [{ id: 'admin', label: 'Security & Audit Logs', icon: ShieldAlert }],
          },
        ]
      : []),
    {
      title: 'SETTINGS',
      items: [{ id: 'settings', label: 'Profile & Settings', icon: Settings }],
    },
  ];

  return (
    <div className="min-h-screen bg-slate-50 flex">
      {/* Sidebar */}
      <aside
        className={`fixed inset-y-0 left-0 z-30 w-64 bg-white border-r border-slate-200/80 flex flex-col justify-between transition-transform lg:static lg:translate-x-0 ${
          mobileMenu ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div className="overflow-y-auto flex-1">
          <div className="h-16 px-6 flex items-center justify-between border-b border-slate-100 sticky top-0 bg-white z-10">
            <div className="flex items-center gap-2.5">
              <div className="w-9 h-9 rounded-xl bg-gradient-to-br from-[#0F3D5E] to-[#0D9488] text-white flex items-center justify-center shadow-sm">
                <ShieldCheck className="w-5 h-5" />
              </div>
              <div>
                <span className="font-extrabold text-slate-900 tracking-tight block leading-none">DATAVAULT AI</span>
                <span className="text-[10px] font-semibold text-teal-700 uppercase tracking-wider">Privacy Scanner</span>
              </div>
            </div>
            <button onClick={() => setMobileMenu(false)} className="lg:hidden text-slate-400">
              <X className="w-5 h-5" />
            </button>
          </div>

          <nav className="p-3.5 space-y-4">
            {navGroups.map((grp) => (
              <div key={grp.title}>
                <p className="px-3 mb-1.5 text-[10px] font-bold tracking-wider text-slate-400 uppercase">
                  {grp.title}
                </p>
                <div className="space-y-0.5">
                  {grp.items.map((item) => {
                    const Icon = item.icon;
                    const active = view === item.id || (view === 'result' && item.id === 'vault');
                    return (
                      <button
                        key={item.id}
                        onClick={() => { setView(item.id); setMobileMenu(false); }}
                        className={`w-full flex items-center gap-2.5 px-3 py-2 rounded-xl text-xs font-semibold transition cursor-pointer ${
                          active
                            ? 'bg-[#0F3D5E] text-white shadow-xs'
                            : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
                        }`}
                      >
                        <Icon className="w-4 h-4 shrink-0" />
                        <span className="truncate">{item.label}</span>
                      </button>
                    );
                  })}
                </div>
              </div>
            ))}
          </nav>
        </div>

        {/* User & Security Footer */}
        <div className="p-4 border-t border-slate-100 space-y-3 bg-white">
          <div className="p-3 rounded-xl bg-slate-50 border border-slate-200/70">
            <p className="text-xs font-bold text-slate-900 truncate">{user.full_name}</p>
            <p className="text-[11px] text-slate-500 truncate">{user.organization_name}</p>
            <span className="inline-block mt-1.5 text-[10px] font-bold uppercase tracking-wider px-2 py-0.5 rounded bg-sky-100 text-sky-800">
              {user.role}
            </span>
          </div>
          <button
            onClick={handleLogout}
            className="w-full flex items-center justify-center gap-2 px-3 py-2 rounded-xl border border-slate-200 hover:bg-rose-50 hover:text-rose-700 hover:border-rose-200 text-xs font-semibold text-slate-600 transition cursor-pointer"
          >
            <LogOut className="w-3.5 h-3.5" />
            Sign Out & Revoke Token
          </button>
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-16 bg-white/80 backdrop-blur-md border-b border-slate-200/80 px-6 flex items-center justify-between sticky top-0 z-20">
          <div className="flex items-center gap-3">
            <button onClick={() => setMobileMenu(true)} className="lg:hidden p-2 rounded-lg border border-slate-200">
              <Menu className="w-5 h-5 text-slate-700" />
            </button>
            <h1 className="text-sm font-bold text-slate-800 hidden sm:block">
              “Before You Share, Scan with DATAVAULT AI.”
            </h1>
          </div>

          <div className="flex items-center gap-3">
            <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-emerald-50 text-emerald-700 border border-emerald-200 text-xs font-semibold">
              <Lock className="w-3 h-3" />
              AES-256-GCM Active
            </span>
          </div>
        </header>

        <main className="flex-1 p-6 max-w-7xl w-full mx-auto">
          {view === 'dashboard' && (
            <DashboardView
              user={user}
              onOpenScan={openScan}
              onGoToScanUpload={() => setView('scan')}
            />
          )}
          {view === 'library' && (
            <DocumentLibraryView
              onOpenScan={openScan}
              onOpenCompare={openCompare}
              onOpenShare={openShare}
            />
          )}
          {view === 'scan' && <ScanUploadView onScanComplete={openScan} />}
          {view === 'bulk' && <BulkScannerView onOpenScan={openScan} />}
          {view === 'advisor' && (
            <RiskAdvisorView
              onOpenScan={openScan}
              onOpenCompare={openCompare}
              onOpenShare={openShare}
            />
          )}
          {view === 'compare' && <VersionCompareView preselectedDocId={selectedDocId} />}
          {view === 'result' && activeScanId && (
            <ScanResultView scanId={activeScanId} onBack={() => setView('dashboard')} />
          )}
          {view === 'vault' && <DocumentsVaultView onOpenScan={openScan} />}
          {view === 'sharing' && <SecureSharingView preselectedDocId={selectedDocId} />}
          {view === 'assistant' && (
            <PrivacyAssistantView
              onOpenScan={openScan}
              onOpenCompare={openCompare}
              onOpenShare={openShare}
              onOpenAdvisor={() => setView('advisor')}
            />
          )}
          {view === 'admin' && user.role === 'admin' && <AdminSecurityView />}
          {view === 'settings' && <SettingsView user={user} />}
        </main>
      </div>
    </div>
  );
}
