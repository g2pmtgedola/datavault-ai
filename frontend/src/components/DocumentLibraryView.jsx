import React, { useEffect, useState } from 'react';
import {
  Folder,
  FolderPlus,
  Search,
  Tag,
  FileText,
  Eye,
  Trash2,
  Edit3,
  X,
  ChevronLeft,
  ChevronRight,
  ShieldCheck,
  ShieldAlert,
  Clock,
  Layers,
} from 'lucide-react';
import { api } from '../api';
import { RiskBadge } from './DashboardView';

const FILTERS = [
  { id: 'all', label: 'All Documents' },
  { id: 'safe', label: 'Safe (Verified Masked)' },
  { id: 'medium', label: 'Medium Risk' },
  { id: 'high', label: 'High Risk' },
  { id: 'critical', label: 'Critical Risk' },
  { id: 'masked', label: 'Masked Documents' },
  { id: 'unprotected', label: 'Unprotected' },
  { id: 'recent', label: 'Recently Uploaded' },
];

export default function DocumentLibraryView({ onOpenScan, onOpenCompare, onOpenShare }) {
  const [library, setLibrary] = useState({ items: [], total: 0, page: 1, total_pages: 1, categories: [] });
  const [folders, setFolders] = useState([]);
  const [tags, setTags] = useState([]);
  const [selectedFolder, setSelectedFolder] = useState(null);
  const [selectedCategory, setSelectedCategory] = useState('');
  const [selectedTag, setSelectedTag] = useState(null);
  const [filterMode, setFilterMode] = useState('all');
  const [searchQ, setSearchQ] = useState('');
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);

  const [newFolderName, setNewFolderName] = useState('');
  const [newTagName, setNewTagName] = useState('');
  const [detailsModal, setDetailsModal] = useState(null);

  const loadMeta = async () => {
    const [fRes, tRes] = await Promise.all([api.listFolders(), api.listTags()]);
    setFolders(fRes.folders || []);
    setTags(tRes.tags || []);
  };

  const loadLibrary = async () => {
    setLoading(true);
    try {
      const res = await api.getLibrary({
        q: searchQ,
        folder_id: selectedFolder,
        category: selectedCategory,
        tag_id: selectedTag,
        filter_mode: filterMode,
        page,
        page_size: 8,
      });
      setLibrary(res);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadMeta();
  }, []);

  useEffect(() => {
    loadLibrary();
  }, [selectedFolder, selectedCategory, selectedTag, filterMode, page, searchQ]);

  const handleCreateFolder = async (e) => {
    e.preventDefault();
    if (!newFolderName.trim()) return;
    await api.createFolder(newFolderName.trim());
    setNewFolderName('');
    loadMeta();
  };

  const handleRenameFolder = async (folder) => {
    const next = window.prompt('Rename folder:', folder.name);
    if (next && next.trim()) {
      await api.renameFolder(folder.folder_id, next.trim());
      loadMeta();
      loadLibrary();
    }
  };

  const handleDeleteFolder = async (folder) => {
    if (!window.confirm(`Delete folder "${folder.name}"? Documents inside will move to Root Library.`)) return;
    await api.deleteFolder(folder.folder_id);
    if (selectedFolder === folder.folder_id) setSelectedFolder(null);
    loadMeta();
    loadLibrary();
  };

  const handleCreateTag = async (e) => {
    e.preventDefault();
    if (!newTagName.trim()) return;
    await api.createTag(newTagName.trim(), 'sky');
    setNewTagName('');
    loadMeta();
  };

  const openDetails = async (docId) => {
    const d = await api.getDocumentDetails(docId);
    setDetailsModal(d);
  };

  const handleMoveFolder = async (docId, folderIdVal) => {
    await api.organizeDocument(docId, { folder_id: Number(folderIdVal) });
    loadMeta();
    loadLibrary();
    if (detailsModal) openDetails(docId);
  };

  const handleChangeCategory = async (docId, catVal) => {
    await api.organizeDocument(docId, { category: catVal });
    loadLibrary();
    if (detailsModal) openDetails(docId);
  };

  const handleToggleDocTag = async (doc, tagId) => {
    const currentIds = (doc.tags || []).map((t) => t.tag_id);
    const nextIds = currentIds.includes(tagId)
      ? currentIds.filter((id) => id !== tagId)
      : [...currentIds, tagId];
    await api.assignDocumentTags(doc.document_id, nextIds);
    loadLibrary();
    if (detailsModal) openDetails(doc.document_id);
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
      {/* Left: Folders & Tags Panel */}
      <div className="lg:col-span-3 space-y-5">
        <div className="bg-white rounded-2xl p-4 border border-slate-200/80 shadow-sm space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-xs font-bold uppercase tracking-wider text-slate-500">Folders</h3>
          </div>
          <form onSubmit={handleCreateFolder} className="flex gap-1.5">
            <input
              type="text"
              value={newFolderName}
              onChange={(e) => setNewFolderName(e.target.value)}
              placeholder="New folder..."
              className="flex-1 px-2.5 py-1.5 rounded-lg border border-slate-200 text-xs outline-none focus:border-sky-500"
            />
            <button type="submit" className="p-1.5 rounded-lg bg-[#0F3D5E] text-white cursor-pointer" title="Create Folder">
              <FolderPlus className="w-4 h-4" />
            </button>
          </form>

          <div className="space-y-1">
            <button
              onClick={() => { setSelectedFolder(null); setPage(1); }}
              className={`w-full flex items-center justify-between px-2.5 py-2 rounded-lg text-xs font-semibold cursor-pointer ${
                selectedFolder === null ? 'bg-sky-50 text-sky-800' : 'text-slate-600 hover:bg-slate-50'
              }`}
            >
              <span className="flex items-center gap-2"><Layers className="w-3.5 h-3.5" /> All Folders</span>
            </button>
            {folders.map((f) => (
              <div
                key={f.folder_id}
                className={`flex items-center justify-between px-2.5 py-1.5 rounded-lg text-xs ${
                  selectedFolder === f.folder_id ? 'bg-sky-50 text-sky-800 font-semibold' : 'text-slate-600 hover:bg-slate-50'
                }`}
              >
                <button
                  onClick={() => { setSelectedFolder(f.folder_id); setPage(1); }}
                  className="flex items-center gap-2 truncate flex-1 text-left cursor-pointer"
                >
                  <Folder className="w-3.5 h-3.5 shrink-0" />
                  <span className="truncate">{f.name}</span>
                  <span className="text-[10px] text-slate-400">({f.doc_count})</span>
                </button>
                <div className="flex items-center gap-1 ml-1">
                  <button onClick={() => handleRenameFolder(f)} className="text-slate-400 hover:text-slate-700 cursor-pointer">
                    <Edit3 className="w-3 h-3" />
                  </button>
                  <button onClick={() => handleDeleteFolder(f)} className="text-slate-400 hover:text-rose-600 cursor-pointer">
                    <Trash2 className="w-3 h-3" />
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* Tags */}
        <div className="bg-white rounded-2xl p-4 border border-slate-200/80 shadow-sm space-y-3">
          <h3 className="text-xs font-bold uppercase tracking-wider text-slate-500">Document Tags</h3>
          <form onSubmit={handleCreateTag} className="flex gap-1.5">
            <input
              type="text"
              value={newTagName}
              onChange={(e) => setNewTagName(e.target.value)}
              placeholder="New tag..."
              className="flex-1 px-2.5 py-1.5 rounded-lg border border-slate-200 text-xs outline-none focus:border-sky-500"
            />
            <button type="submit" className="px-2.5 py-1.5 rounded-lg bg-teal-600 text-white text-xs font-bold cursor-pointer">
              +
            </button>
          </form>
          <div className="flex flex-wrap gap-1.5">
            <button
              onClick={() => { setSelectedTag(null); setPage(1); }}
              className={`px-2 py-1 rounded-md text-[11px] font-semibold cursor-pointer ${
                selectedTag === null ? 'bg-slate-800 text-white' : 'bg-slate-100 text-slate-600'
              }`}
            >
              All
            </button>
            {tags.map((t) => (
              <button
                key={t.tag_id}
                onClick={() => { setSelectedTag(selectedTag === t.tag_id ? null : t.tag_id); setPage(1); }}
                className={`px-2 py-1 rounded-md text-[11px] font-semibold inline-flex items-center gap-1 cursor-pointer ${
                  selectedTag === t.tag_id ? 'bg-sky-700 text-white' : 'bg-sky-50 text-sky-800 border border-sky-200/70'
                }`}
              >
                <Tag className="w-2.5 h-2.5" /> {t.name}
              </button>
            ))}
          </div>
        </div>
      </div>

      {/* Right: Library Table & Filters */}
      <div className="lg:col-span-9 space-y-4">
        <div className="bg-white rounded-2xl p-4 border border-slate-200/80 shadow-sm space-y-3">
          <div className="flex flex-col md:flex-row gap-3">
            <div className="relative flex-1">
              <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
              <input
                type="text"
                value={searchQ}
                onChange={(e) => { setSearchQ(e.target.value); setPage(1); }}
                placeholder="Search by filename, category, tag, date (YYYY-MM-DD), risk..."
                className="w-full pl-9 pr-3 py-2 rounded-xl border border-slate-200 text-sm outline-none focus:border-sky-500"
              />
            </div>
            <select
              value={selectedCategory}
              onChange={(e) => { setSelectedCategory(e.target.value); setPage(1); }}
              className="px-3 py-2 rounded-xl border border-slate-200 text-sm bg-white outline-none focus:border-sky-500"
            >
              <option value="">All Categories</option>
              {(library.categories || []).map((c) => (
                <option key={c} value={c}>{c}</option>
              ))}
            </select>
          </div>

          <div className="flex flex-wrap gap-1.5">
            {FILTERS.map((f) => (
              <button
                key={f.id}
                onClick={() => { setFilterMode(f.id); setPage(1); }}
                className={`px-3 py-1 rounded-full text-xs font-semibold transition cursor-pointer ${
                  filterMode === f.id
                    ? 'bg-[#0F3D5E] text-white'
                    : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
                }`}
              >
                {f.label}
              </button>
            ))}
          </div>
        </div>

        {/* Table */}
        <div className="bg-white rounded-2xl border border-slate-200/80 shadow-sm overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="bg-slate-50 text-xs font-semibold text-slate-500 uppercase">
                <tr>
                  <th className="px-5 py-3">Document</th>
                  <th className="px-5 py-3">Folder & Category</th>
                  <th className="px-5 py-3">Risk</th>
                  <th className="px-5 py-3">Protection</th>
                  <th className="px-5 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {loading ? (
                  <tr><td colSpan={5} className="px-5 py-10 text-center text-slate-400">Loading library...</td></tr>
                ) : library.items.length === 0 ? (
                  <tr><td colSpan={5} className="px-5 py-10 text-center text-slate-400">No matching documents found.</td></tr>
                ) : (
                  library.items.map((d) => (
                    <tr key={d.document_id} className="hover:bg-slate-50/70">
                      <td className="px-5 py-3.5">
                        <div className="flex items-start gap-2.5">
                          <div className="p-2 rounded-lg bg-sky-50 text-sky-700 shrink-0">
                            <FileText className="w-4 h-4" />
                          </div>
                          <div>
                            <p className="font-semibold text-slate-900">{d.file_name}</p>
                            <p className="text-[11px] text-slate-500">
                              {d.file_type} • {d.owner_name} • {new Date(d.uploaded_at).toLocaleDateString()}
                            </p>
                            {d.tags.length > 0 && (
                              <div className="flex flex-wrap gap-1 mt-1">
                                {d.tags.map((t) => (
                                  <span key={t.tag_id} className="text-[10px] px-1.5 py-0.5 rounded bg-sky-50 text-sky-700 font-semibold">
                                    #{t.name}
                                  </span>
                                ))}
                              </div>
                            )}
                          </div>
                        </div>
                      </td>
                      <td className="px-5 py-3.5 text-xs">
                        <p className="font-semibold text-slate-700">{d.folder_name}</p>
                        <p className="text-slate-500">{d.category}</p>
                      </td>
                      <td className="px-5 py-3.5">
                        {d.risk_level ? <RiskBadge level={d.risk_level} score={d.risk_score} /> : <span className="text-xs text-slate-400">Not scanned</span>}
                      </td>
                      <td className="px-5 py-3.5">
                        <span className={`text-xs font-semibold px-2.5 py-1 rounded-full ${
                          d.protection_status === 'Protected'
                            ? 'bg-emerald-50 text-emerald-700'
                            : d.protection_status === 'Requires Protection'
                            ? 'bg-amber-50 text-amber-700'
                            : 'bg-slate-100 text-slate-700'
                        }`}>
                          {d.protection_status}
                        </span>
                      </td>
                      <td className="px-5 py-3.5 text-right space-x-1.5">
                        <button
                          onClick={() => openDetails(d.document_id)}
                          className="px-2.5 py-1.5 rounded-lg bg-slate-100 hover:bg-slate-200 text-slate-800 text-xs font-semibold cursor-pointer"
                        >
                          Details
                        </button>
                        {d.latest_scan_id && (
                          <button
                            onClick={() => onOpenScan(d.latest_scan_id)}
                            className="px-2.5 py-1.5 rounded-lg bg-sky-50 hover:bg-sky-100 text-sky-800 text-xs font-semibold cursor-pointer"
                          >
                            <Eye className="w-3.5 h-3.5 inline mr-1" />Scan
                          </button>
                        )}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>

          {/* Pagination */}
          <div className="px-5 py-3 bg-slate-50 border-t border-slate-100 flex items-center justify-between text-xs text-slate-600">
            <span>Showing page {library.page} of {library.total_pages} ({library.total} total)</span>
            <div className="flex gap-1.5">
              <button
                disabled={page <= 1}
                onClick={() => setPage((p) => p - 1)}
                className="p-1.5 rounded-lg border border-slate-200 bg-white disabled:opacity-40 cursor-pointer"
              >
                <ChevronLeft className="w-4 h-4" />
              </button>
              <button
                disabled={page >= library.total_pages}
                onClick={() => setPage((p) => p + 1)}
                className="p-1.5 rounded-lg border border-slate-200 bg-white disabled:opacity-40 cursor-pointer"
              >
                <ChevronRight className="w-4 h-4" />
              </button>
            </div>
          </div>
        </div>
      </div>

      {/* Document Details Modal */}
      {detailsModal && (
        <div className="fixed inset-0 z-50 bg-slate-900/40 backdrop-blur-xs flex items-center justify-center p-4">
          <div className="bg-white rounded-3xl max-w-3xl w-full max-h-[88vh] overflow-y-auto p-6 shadow-2xl border border-slate-200 space-y-5">
            <div className="flex items-start justify-between border-b border-slate-100 pb-4">
              <div>
                <h3 className="text-lg font-extrabold text-slate-900">{detailsModal.document.file_name}</h3>
                <p className="text-xs text-slate-500 font-mono mt-0.5">
                  SHA-256: {detailsModal.document.file_sha256.slice(0, 24)}... • Owner: {detailsModal.document.owner_name}
                </p>
              </div>
              <button onClick={() => setDetailsModal(null)} className="p-1.5 rounded-lg hover:bg-slate-100 cursor-pointer">
                <X className="w-5 h-5 text-slate-500" />
              </button>
            </div>

            {/* Organization Controls */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 bg-slate-50 p-4 rounded-2xl">
              <div>
                <label className="block text-[11px] font-bold text-slate-500 uppercase mb-1">Folder</label>
                <select
                  value={detailsModal.document.folder_id || 0}
                  onChange={(e) => handleMoveFolder(detailsModal.document.document_id, e.target.value)}
                  className="w-full px-3 py-2 rounded-xl border border-slate-200 bg-white text-xs font-semibold"
                >
                  <option value={0}>Root Library</option>
                  {folders.map((f) => <option key={f.folder_id} value={f.folder_id}>{f.name}</option>)}
                </select>
              </div>
              <div>
                <label className="block text-[11px] font-bold text-slate-500 uppercase mb-1">Business Category</label>
                <select
                  value={detailsModal.document.category}
                  onChange={(e) => handleChangeCategory(detailsModal.document.document_id, e.target.value)}
                  className="w-full px-3 py-2 rounded-xl border border-slate-200 bg-white text-xs font-semibold"
                >
                  {(library.categories || []).map((c) => <option key={c} value={c}>{c}</option>)}
                </select>
              </div>
              <div className="md:col-span-2">
                <label className="block text-[11px] font-bold text-slate-500 uppercase mb-1.5">Assign Tags</label>
                <div className="flex flex-wrap gap-1.5">
                  {tags.map((t) => {
                    const active = detailsModal.document.tags.some((dt) => dt.tag_id === t.tag_id);
                    return (
                      <button
                        key={t.tag_id}
                        type="button"
                        onClick={() => handleToggleDocTag(detailsModal.document, t.tag_id)}
                        className={`px-2.5 py-1 rounded-lg text-xs font-semibold cursor-pointer ${
                          active ? 'bg-sky-700 text-white' : 'bg-white border border-slate-200 text-slate-600'
                        }`}
                      >
                        #{t.name}
                      </button>
                    );
                  })}
                  {tags.length === 0 && <span className="text-xs text-slate-400">Create tags on the left panel first.</span>}
                </div>
              </div>
            </div>

            {/* Quick Actions */}
            <div className="flex flex-wrap gap-2">
              {detailsModal.scan_history[0] && (
                <button
                  onClick={() => { setDetailsModal(null); onOpenScan(detailsModal.scan_history[0].scan_id); }}
                  className="px-3.5 py-2 rounded-xl bg-[#0F3D5E] text-white text-xs font-bold cursor-pointer"
                >
                  Open Scan & Masking Studio
                </button>
              )}
              <button
                onClick={() => { setDetailsModal(null); onOpenCompare(detailsModal.document.document_id); }}
                className="px-3.5 py-2 rounded-xl bg-indigo-50 text-indigo-800 text-xs font-bold cursor-pointer"
              >
                Compare Versions ({detailsModal.versions.length})
              </button>
              <button
                onClick={() => { setDetailsModal(null); onOpenShare(detailsModal.document.document_id); }}
                className="px-3.5 py-2 rounded-xl bg-teal-50 text-teal-800 text-xs font-bold cursor-pointer"
              >
                Create Secure Share Link
              </button>
            </div>

            {/* Versions & Security History */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="border border-slate-200 rounded-2xl p-4">
                <h4 className="text-xs font-bold uppercase text-slate-500 mb-2 flex items-center gap-1.5">
                  <ShieldCheck className="w-3.5 h-3.5 text-teal-600" /> Versions & Masking
                </h4>
                <div className="space-y-2 text-xs">
                  {detailsModal.versions.map((v) => (
                    <div key={v.version_id} className="flex items-center justify-between p-2 rounded-lg bg-slate-50">
                      <span className="font-semibold">v{v.version_number} ({v.version_type})</span>
                      <RiskBadge level={v.risk_level} score={v.risk_score} />
                    </div>
                  ))}
                </div>
              </div>
              <div className="border border-slate-200 rounded-2xl p-4">
                <h4 className="text-xs font-bold uppercase text-slate-500 mb-2 flex items-center gap-1.5">
                  <Clock className="w-3.5 h-3.5 text-sky-600" /> Recent Security Activities
                </h4>
                <div className="space-y-1.5 text-xs max-h-40 overflow-y-auto">
                  {detailsModal.security_activities.map((a) => (
                    <div key={a.log_id} className="p-2 rounded-lg bg-slate-50">
                      <span className="font-mono font-bold text-sky-800">{a.action}</span>
                      <p className="text-slate-500">{a.details}</p>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
