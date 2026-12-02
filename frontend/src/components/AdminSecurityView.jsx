import React, { useEffect, useState } from 'react';
import { ShieldAlert, Activity, Users, Lock, CheckCircle2, Ban, SlidersHorizontal, Plus, Trash2 } from 'lucide-react';
import { api } from '../api';

export default function AdminSecurityView() {
  const [tab, setTab] = useState('audit');
  const [logs, setLogs] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [users, setUsers] = useState([]);
  const [attributes, setAttributes] = useState([]);
  const [loading, setLoading] = useState(true);

  const [attrName, setAttrName] = useState('');
  const [attrCategory, setAttrCategory] = useState('Custom Attribute');
  const [patternType, setPatternType] = useState('keyword');
  const [patternValue, setPatternValue] = useState('');
  const [sensitivity, setSensitivity] = useState('High');
  const [attrError, setAttrError] = useState('');

  const loadAll = async () => {
    setLoading(true);
    try {
      const [l, a, u, attrs] = await Promise.all([
        api.getAuditLogs(),
        api.getAdminAlerts(),
        api.getAdminUsers(),
        api.getAdminAttributes(),
      ]);
      setLogs(l.audit_logs || []);
      setAlerts(a.alerts || []);
      setUsers(u.users || []);
      setAttributes(attrs.attributes || []);
    } catch {
      // handled by auth layer
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadAll();
  }, []);

  const handleToggleUser = async (userId) => {
    await api.toggleAdminUser(userId);
    loadAll();
  };

  const handleAddAttribute = async (e) => {
    e.preventDefault();
    setAttrError('');
    try {
      await api.createAdminAttribute({
        attribute_name: attrName,
        data_category: attrCategory,
        pattern_type: patternType,
        pattern_value: patternValue,
        sensitivity_level: sensitivity,
      });
      setAttrName('');
      setPatternValue('');
      loadAll();
    } catch (err) {
      setAttrError(err.message);
    }
  };

  return (
    <div className="space-y-6">
      {/* Admin Security Header */}
      <div className="bg-white rounded-2xl p-6 border border-slate-200/80 shadow-sm flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <div className="inline-flex items-center gap-1.5 text-xs font-bold text-teal-700 bg-teal-50 px-3 py-1 rounded-full border border-teal-200 mb-2">
            <Lock className="w-3.5 h-3.5" />
            Administrator Cybersecurity Center
          </div>
          <h2 className="text-xl font-bold text-slate-900">Audit Trail, Security Alerts & RBAC</h2>
          <p className="text-xs text-slate-500 mt-0.5">
            Privacy-preserving audit logs: sensitive document contents and JWT tokens are never recorded.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 bg-slate-100 p-1 rounded-xl">
          {[
            { id: 'audit', label: `Audit Logs (${logs.length})`, icon: Activity },
            { id: 'alerts', label: `Security Alerts (${alerts.length})`, icon: ShieldAlert },
            { id: 'users', label: `Users (${users.length})`, icon: Users },
            { id: 'attributes', label: `Masking Attributes (${attributes.length})`, icon: SlidersHorizontal },
          ].map((t) => {
            const Icon = t.icon;
            return (
              <button
                key={t.id}
                onClick={() => setTab(t.id)}
                className={`px-3.5 py-2 rounded-lg text-xs font-semibold inline-flex items-center gap-1.5 transition cursor-pointer ${
                  tab === t.id ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                <Icon className="w-3.5 h-3.5" />
                {t.label}
              </button>
            );
          })}
        </div>
      </div>

      {/* Tab Content */}
      {loading ? (
        <div className="bg-white rounded-2xl p-10 text-center text-slate-400 border border-slate-200">
          Loading security telemetry...
        </div>
      ) : tab === 'audit' ? (
        <div className="bg-white rounded-2xl border border-slate-200/80 shadow-sm overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 text-slate-500 uppercase font-semibold">
                <tr>
                  <th className="px-5 py-3">Timestamp</th>
                  <th className="px-5 py-3">User</th>
                  <th className="px-5 py-3">Action</th>
                  <th className="px-5 py-3">Severity</th>
                  <th className="px-5 py-3">IP Address</th>
                  <th className="px-5 py-3">Details</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {logs.map((l) => (
                  <tr key={l.log_id} className="hover:bg-slate-50">
                    <td className="px-5 py-3 font-mono text-slate-500 whitespace-nowrap">
                      {new Date(l.created_at).toLocaleString()}
                    </td>
                    <td className="px-5 py-3 font-semibold text-slate-800">{l.user_email}</td>
                    <td className="px-5 py-3 font-mono font-semibold text-sky-800">{l.action}</td>
                    <td className="px-5 py-3">
                      <span
                        className={`px-2 py-0.5 rounded-full font-bold ${
                          l.severity === 'CRITICAL'
                            ? 'bg-rose-100 text-rose-700'
                            : l.severity === 'WARNING'
                            ? 'bg-amber-100 text-amber-700'
                            : 'bg-slate-100 text-slate-700'
                        }`}
                      >
                        {l.severity}
                      </span>
                    </td>
                    <td className="px-5 py-3 font-mono text-slate-600">{l.ip_address}</td>
                    <td className="px-5 py-3 text-slate-600">{l.details}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      ) : tab === 'alerts' ? (
        <div className="space-y-3">
          {alerts.length === 0 ? (
            <div className="bg-white rounded-2xl p-10 text-center text-slate-500 border border-slate-200">
              <CheckCircle2 className="w-8 h-8 mx-auto mb-2 text-emerald-500" />
              No security alerts triggered. All uploads, logins, and tenant boundaries are clean.
            </div>
          ) : (
            alerts.map((a) => (
              <div key={a.alert_id} className="bg-white rounded-2xl p-4 border border-rose-200/80 shadow-sm flex items-start justify-between gap-4">
                <div className="flex items-start gap-3">
                  <div className="p-2 rounded-xl bg-rose-50 text-rose-600 shrink-0">
                    <ShieldAlert className="w-5 h-5" />
                  </div>
                  <div>
                    <p className="text-sm font-bold text-slate-900">{a.alert_type}</p>
                    <p className="text-xs text-slate-600 mt-0.5">{a.description}</p>
                    <p className="text-[11px] font-mono text-slate-400 mt-1">
                      IP: {a.ip_address} • {new Date(a.created_at).toLocaleString()}
                    </p>
                  </div>
                </div>
              </div>
            ))
          )}
        </div>
      ) : tab === 'users' ? (
        <div className="bg-white rounded-2xl border border-slate-200/80 shadow-sm overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="bg-slate-50 text-xs text-slate-500 uppercase font-semibold">
                <tr>
                  <th className="px-6 py-3">Name</th>
                  <th className="px-6 py-3">Email</th>
                  <th className="px-6 py-3">Organization</th>
                  <th className="px-6 py-3">Role</th>
                  <th className="px-6 py-3">Status</th>
                  <th className="px-6 py-3 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {users.map((u) => (
                  <tr key={u.user_id} className="hover:bg-slate-50">
                    <td className="px-6 py-3.5 font-semibold text-slate-900">{u.full_name}</td>
                    <td className="px-6 py-3.5 text-xs font-mono text-slate-600">{u.email}</td>
                    <td className="px-6 py-3.5 text-xs text-slate-700">{u.organization_name}</td>
                    <td className="px-6 py-3.5">
                      <span className={`text-xs font-bold px-2.5 py-0.5 rounded-full ${
                        u.role === 'admin' ? 'bg-indigo-50 text-indigo-700' : 'bg-sky-50 text-sky-700'
                      }`}>
                        {u.role}
                      </span>
                    </td>
                    <td className="px-6 py-3.5">
                      <span className={`text-xs font-semibold ${u.is_active ? 'text-emerald-700' : 'text-rose-600'}`}>
                        {u.is_active ? 'Active' : 'Deactivated'}
                      </span>
                    </td>
                    <td className="px-6 py-3.5 text-right">
                      <button
                        onClick={() => handleToggleUser(u.user_id)}
                        className="inline-flex items-center gap-1 px-3 py-1 rounded-lg border border-slate-200 hover:bg-slate-100 text-xs font-semibold text-slate-700 cursor-pointer"
                      >
                        <Ban className="w-3.5 h-3.5" />
                        {u.is_active ? 'Deactivate' : 'Activate'}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      ) : (
        <div className="space-y-6">
          {/* Add Custom Masking Attribute Form */}
          <form onSubmit={handleAddAttribute} className="bg-white rounded-2xl p-6 border border-slate-200/80 shadow-sm space-y-4">
            <div>
              <h3 className="text-base font-bold text-slate-900">Add Custom Masking Attribute</h3>
              <p className="text-xs text-slate-500">
                Define custom keywords or regex patterns (e.g. Student Matric No, Reference ID, Secret Code) to automatically detect and mask in all scans.
              </p>
            </div>
            {attrError && (
              <div className="p-3 rounded-xl bg-rose-50 border border-rose-200 text-rose-700 text-xs font-medium">
                {attrError}
              </div>
            )}
            <div className="grid grid-cols-1 md:grid-cols-5 gap-3">
              <input
                type="text"
                required
                value={attrName}
                onChange={(e) => setAttrName(e.target.value)}
                placeholder="Attribute Name (e.g. No. Matrik)"
                className="px-3 py-2 rounded-xl border border-slate-200 text-sm outline-none focus:border-sky-500"
              />
              <select
                value={attrCategory}
                onChange={(e) => setAttrCategory(e.target.value)}
                className="px-3 py-2 rounded-xl border border-slate-200 text-sm outline-none focus:border-sky-500 bg-white"
              >
                <option value="Custom Attribute">Custom Attribute</option>
                <option value="Personal Identity">Personal Identity</option>
                <option value="Contact Information">Contact Information</option>
                <option value="Financial Information">Financial Information</option>
                <option value="Employment Information">Employment Information</option>
                <option value="Business Information">Business Information</option>
              </select>
              <select
                value={patternType}
                onChange={(e) => setPatternType(e.target.value)}
                className="px-3 py-2 rounded-xl border border-slate-200 text-sm outline-none focus:border-sky-500 bg-white"
              >
                <option value="keyword">Exact Keyword / Phrase</option>
                <option value="regex">Regex Pattern</option>
              </select>
              <input
                type="text"
                required
                value={patternValue}
                onChange={(e) => setPatternValue(e.target.value)}
                placeholder={patternType === 'regex' ? 'e.g. \\bPMTG\\d{6}\\b' : 'e.g. SULIT / RAHSIA'}
                className="px-3 py-2 rounded-xl border border-slate-200 text-sm font-mono outline-none focus:border-sky-500"
              />
              <div className="flex gap-2">
                <select
                  value={sensitivity}
                  onChange={(e) => setSensitivity(e.target.value)}
                  className="px-2.5 py-2 rounded-xl border border-slate-200 text-sm outline-none focus:border-sky-500 bg-white flex-1"
                >
                  <option value="Medium">Medium</option>
                  <option value="High">High</option>
                  <option value="Critical">Critical</option>
                </select>
                <button
                  type="submit"
                  className="px-4 py-2 rounded-xl bg-[#0F3D5E] hover:bg-[#0c314c] text-white text-sm font-bold inline-flex items-center gap-1.5 cursor-pointer shrink-0"
                >
                  <Plus className="w-4 h-4" /> Add
                </button>
              </div>
            </div>
          </form>

          {/* Existing Attributes Table */}
          <div className="bg-white rounded-2xl border border-slate-200/80 shadow-sm overflow-hidden">
            <table className="w-full text-left text-sm">
              <thead className="bg-slate-50 text-xs text-slate-500 uppercase font-semibold">
                <tr>
                  <th className="px-6 py-3">Attribute Name</th>
                  <th className="px-6 py-3">Category</th>
                  <th className="px-6 py-3">Type & Pattern</th>
                  <th className="px-6 py-3">Sensitivity</th>
                  <th className="px-6 py-3">Status</th>
                  <th className="px-6 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {attributes.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="px-6 py-8 text-center text-slate-400">
                      No custom masking attributes added yet.
                    </td>
                  </tr>
                ) : (
                  attributes.map((a) => (
                    <tr key={a.attribute_id} className="hover:bg-slate-50">
                      <td className="px-6 py-3.5 font-semibold text-slate-900">{a.attribute_name}</td>
                      <td className="px-6 py-3.5 text-xs text-slate-600">{a.data_category}</td>
                      <td className="px-6 py-3.5 text-xs font-mono text-sky-800">
                        <span className="px-2 py-0.5 rounded bg-sky-50 mr-1.5">{a.pattern_type}</span>
                        {a.pattern_value}
                      </td>
                      <td className="px-6 py-3.5 text-xs font-semibold text-slate-700">{a.sensitivity_level}</td>
                      <td className="px-6 py-3.5">
                        <span className={`text-xs font-semibold ${a.is_active ? 'text-emerald-700' : 'text-slate-400'}`}>
                          {a.is_active ? 'Active' : 'Disabled'}
                        </span>
                      </td>
                      <td className="px-6 py-3.5 text-right space-x-2">
                        <button
                          onClick={async () => { await api.toggleAdminAttribute(a.attribute_id); loadAll(); }}
                          className="px-2.5 py-1 rounded-lg border border-slate-200 hover:bg-slate-100 text-xs font-semibold text-slate-700 cursor-pointer"
                        >
                          {a.is_active ? 'Disable' : 'Enable'}
                        </button>
                        <button
                          onClick={async () => { await api.deleteAdminAttribute(a.attribute_id); loadAll(); }}
                          className="p-1.5 rounded-lg bg-rose-50 hover:bg-rose-100 text-rose-700 cursor-pointer inline-flex items-center"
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
      )}
    </div>
  );
}
