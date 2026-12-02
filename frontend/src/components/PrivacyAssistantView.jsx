import React, { useEffect, useState } from 'react';
import { Bot, Send, Trash2, Sparkles, ShieldCheck, Loader2, ArrowUpRight } from 'lucide-react';
import { api } from '../api';

const SUGGESTED_QUESTIONS = [
  'What are the main privacy risks in this document?',
  'Which information should I mask?',
  'Why is this document classified as high risk?',
  'Is this document suitable for external sharing?',
  'Apakah risiko privasi utama dalam dokumen ini?',
  'Maklumat mana yang perlu saya mask sebelum kongsi?',
  'Terangkan keputusan imbasan dalam bahasa mudah.',
];

export default function PrivacyAssistantView({ onOpenScan, onOpenCompare, onOpenShare, onOpenAdvisor }) {
  const [docs, setDocs] = useState([]);
  const [selectedDocId, setSelectedDocId] = useState('');
  const [convId, setConvId] = useState(null);
  const [messages, setMessages] = useState([]);
  const [input, setInput] = useState('');
  const [sending, setSending] = useState(false);
  const [config, setConfig] = useState(null);

  useEffect(() => {
    api.listDocuments().then((r) => {
      const list = r.documents || [];
      setDocs(list);
      if (list.length > 0) setSelectedDocId(String(list[0].document_id));
    });
    api.getAssistantConfig().then(setConfig).catch(() => {});
  }, []);

  const sendMessage = async (text) => {
    const msg = (text ?? input).trim();
    if (!msg) return;
    if (!text) setInput('');

    setMessages((prev) => [...prev, { role: 'user', content: msg, suggested_actions: [] }]);
    setSending(true);
    try {
      const res = await api.chatAssistant({
        conversation_id: convId,
        document_id: selectedDocId ? Number(selectedDocId) : null,
        message: msg,
      });
      if (res.conversation_id) setConvId(res.conversation_id);
      setMessages((prev) => [
        ...prev,
        {
          role: 'assistant',
          content: res.reply,
          suggested_actions: res.suggested_actions || [],
        },
      ]);
    } catch (err) {
      setMessages((prev) => [...prev, { role: 'assistant', content: `Error: ${err.message}`, suggested_actions: [] }]);
    } finally {
      setSending(false);
    }
  };

  const handleClear = async () => {
    if (convId) {
      await api.clearConversation(convId).catch(() => {});
    }
    setConvId(null);
    setMessages([]);
  };

  const handleActionClick = (act) => {
    if (act.type === 'open_scan' && act.scan_id) onOpenScan(act.scan_id);
    else if (act.type === 'advisor') onOpenAdvisor();
    else if (act.type === 'compare' && act.document_id) onOpenCompare(act.document_id);
    else if (act.type === 'share' && act.document_id) onOpenShare(act.document_id);
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
      {/* Left: Context & Suggested Questions */}
      <div className="lg:col-span-4 space-y-4">
        <div className="bg-white rounded-2xl p-5 border border-slate-200/80 shadow-sm space-y-3">
          <div className="flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-teal-600" />
            <h3 className="text-xs font-bold uppercase text-slate-500">Document Context</h3>
          </div>
          <select
            value={selectedDocId}
            onChange={(e) => { setSelectedDocId(e.target.value); setConvId(null); setMessages([]); }}
            className="w-full px-3 py-2 rounded-xl border border-slate-200 text-sm bg-white"
          >
            <option value="">General Privacy Advice (No Doc)</option>
            {docs.map((d) => (
              <option key={d.document_id} value={d.document_id}>
                {d.file_name} ({d.risk_level || 'Unscanned'})
              </option>
            ))}
          </select>
          {config && (
            <p className="text-[11px] text-slate-500 bg-slate-50 p-2.5 rounded-xl border border-slate-100">
              Engine: <strong className="text-slate-700">{config.provider_name}</strong>. {config.privacy_notice}
            </p>
          )}
        </div>

        <div className="bg-white rounded-2xl p-5 border border-slate-200/80 shadow-sm space-y-2.5">
          <h3 className="text-xs font-bold uppercase text-slate-500 flex items-center gap-1.5">
            <Sparkles className="w-3.5 h-3.5 text-indigo-600" /> Suggested Questions (EN / BM)
          </h3>
          <div className="space-y-1.5">
            {SUGGESTED_QUESTIONS.map((q) => (
              <button
                key={q}
                onClick={() => sendMessage(q)}
                className="w-full text-left px-3 py-2 rounded-xl bg-slate-50 hover:bg-sky-50 text-xs font-medium text-slate-700 hover:text-sky-900 transition cursor-pointer"
              >
                {q}
              </button>
            ))}
          </div>
        </div>
      </div>

      {/* Right: Chat Window */}
      <div className="lg:col-span-8 bg-white rounded-2xl border border-slate-200/80 shadow-sm flex flex-col h-[620px] overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-100 flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <div className="w-9 h-9 rounded-xl bg-indigo-50 text-indigo-700 flex items-center justify-center">
              <Bot className="w-5 h-5" />
            </div>
            <div>
              <h2 className="text-sm font-bold text-slate-900">DATAVAULT AI Privacy Assistant</h2>
              <p className="text-[11px] text-slate-500">Bilingual (English & Bahasa Melayu) • Tenant-isolated & prompt-injection protected</p>
            </div>
          </div>
          <button
            onClick={handleClear}
            className="px-3 py-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 text-xs font-semibold text-slate-600 inline-flex items-center gap-1 cursor-pointer"
          >
            <Trash2 className="w-3.5 h-3.5" /> Clear
          </button>
        </div>

        <div className="flex-1 p-6 overflow-y-auto space-y-4 bg-slate-50/40">
          {messages.length === 0 && (
            <div className="h-full flex flex-col items-center justify-center text-center text-slate-400 max-w-md mx-auto">
              <Bot className="w-10 h-10 mb-2 text-indigo-300" />
              <p className="text-sm font-semibold text-slate-600">Ask me anything about your document privacy & risk score.</p>
              <p className="text-xs mt-1">Saya boleh menjawab dalam Bahasa Melayu atau English berdasarkan keputusan imbasan sebenar.</p>
            </div>
          )}

          {messages.map((m, idx) => (
            <div key={idx} className={`flex ${m.role === 'user' ? 'justify-end' : 'justify-start'}`}>
              <div
                className={`max-w-[85%] rounded-2xl px-4 py-3 text-sm whitespace-pre-line ${
                  m.role === 'user'
                    ? 'bg-[#0F3D5E] text-white'
                    : 'bg-white border border-slate-200 text-slate-800 shadow-xs'
                }`}
              >
                {m.content}
                {m.suggested_actions?.length > 0 && (
                  <div className="flex flex-wrap gap-1.5 mt-3 pt-2.5 border-t border-slate-100">
                    {m.suggested_actions.map((act, i) => (
                      <button
                        key={i}
                        onClick={() => handleActionClick(act)}
                        className="px-2.5 py-1 rounded-lg bg-sky-50 hover:bg-sky-100 text-sky-800 text-xs font-semibold inline-flex items-center gap-1 cursor-pointer"
                      >
                        {act.label} <ArrowUpRight className="w-3 h-3" />
                      </button>
                    ))}
                  </div>
                )}
              </div>
            </div>
          ))}

          {sending && (
            <div className="flex items-center gap-2 text-xs text-slate-500">
              <Loader2 className="w-4 h-4 animate-spin text-indigo-600" /> Analyzing grounded document context...
            </div>
          )}
        </div>

        <form
          onSubmit={(e) => { e.preventDefault(); sendMessage(); }}
          className="p-4 border-t border-slate-100 bg-white flex gap-2"
        >
          <input
            type="text"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            placeholder="Ask in English or Bahasa Melayu..."
            className="flex-1 px-4 py-2.5 rounded-xl border border-slate-200 text-sm outline-none focus:border-sky-500"
          />
          <button
            type="submit"
            disabled={sending || !input.trim()}
            className="px-5 py-2.5 rounded-xl bg-[#0F3D5E] hover:bg-[#0c314c] text-white text-sm font-bold inline-flex items-center gap-1.5 disabled:opacity-50 cursor-pointer"
          >
            <Send className="w-4 h-4" /> Send
          </button>
        </form>
      </div>
    </div>
  );
}
