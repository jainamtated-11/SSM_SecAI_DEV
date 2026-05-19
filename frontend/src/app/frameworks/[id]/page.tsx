'use client';

import { useEffect, useState } from 'react';
import { useParams, useRouter } from 'next/navigation';
import { api } from '@/lib/api';
import { Framework, Control } from '@/lib/types';
import StatusBadge from '@/components/StatusBadge';
import ScoreCard from '@/components/ScoreCard';
import { ArrowLeft, ChevronDown, ChevronRight, Cpu, X } from 'lucide-react';

export default function FrameworkDetailPage() {
  const params = useParams();
  const router = useRouter();
  const [framework, setFramework] = useState<Framework | null>(null);
  const [loading, setLoading] = useState(true);
  const [expandedDomains, setExpandedDomains] = useState<Set<string>>(new Set());
  const [selectedControl, setSelectedControl] = useState<Control | null>(null);
  const [editStatus, setEditStatus] = useState('');
  const [editNotes, setEditNotes] = useState('');
  const [editEvidenceType, setEditEvidenceType] = useState('');
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    const id = Number(params.id);
    if (!id) return;
    api
      .getFramework(id)
      .then(setFramework)
      .catch(() => {})
      .finally(() => setLoading(false));
  }, [params.id]);

  const toggleDomain = (domain: string) => {
    setExpandedDomains((prev) => {
      const next = new Set(prev);
      if (next.has(domain)) next.delete(domain);
      else next.add(domain);
      return next;
    });
  };

  const openControlDetail = (control: Control) => {
    setSelectedControl(control);
    setEditStatus((control as any).status || 'not_assessed');
    setEditNotes('');
    setEditEvidenceType('manual');
  };

  const handleSave = async () => {
    if (!selectedControl) return;
    setSaving(true);
    try {
      const payload = { status: editStatus, notes: editNotes, evidence_type: editEvidenceType };
      await api.createCompliance({ control_id: selectedControl.id, ...payload });
      // Reload
      const updated = await api.getFramework(Number(params.id));
      setFramework(updated);
      setSelectedControl(null);
    } catch {
      // ignore
    } finally {
      setSaving(false);
    }
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center h-64">
        <div className="w-8 h-8 border-2 border-blue-500 border-t-transparent rounded-full animate-spin" />
      </div>
    );
  }

  if (!framework) {
    return <div className="text-gray-400">Framework not found</div>;
  }

  // Group controls by domain
  const domains: Record<string, Control[]> = {};
  (framework.controls || []).forEach((c) => {
    const d = c.domain || 'General';
    if (!domains[d]) domains[d] = [];
    domains[d].push(c);
  });

  // Compute framework score (matching backend formula: pass + 0.5*partial / total * 100)
  const controls = framework.controls || [];
  const passCount = controls.filter((c) => (c as any).status === 'pass').length;
  const partialCount = controls.filter((c) => (c as any).status === 'partial').length;
  const score = controls.length > 0 ? ((passCount + 0.5 * partialCount) / controls.length) * 100 : 0;

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center gap-4">
        <button
          onClick={() => router.back()}
          className="p-2 bg-gray-900 border border-gray-800 rounded-lg text-gray-400 hover:text-white transition-colors"
        >
          <ArrowLeft className="w-5 h-5" />
        </button>
        <div>
          <h1 className="text-2xl font-bold text-white">{framework.name}</h1>
          <p className="text-gray-400 mt-1">
            {framework.version} &middot; {controls.length} controls
          </p>
        </div>
      </div>

      {/* Score overview */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <ScoreCard label="Compliance Score" score={Math.round(score * 10) / 10} subtitle={`${passCount} of ${controls.length} passing${partialCount ? `, ${partialCount} partial` : ''}`} />
        <div className="bg-gray-900 border border-gray-800 rounded-lg p-6">
          <p className="text-sm text-gray-400 mb-1">Description</p>
          <p className="text-white text-sm">{framework.description || 'No description available'}</p>
        </div>
        <div className="bg-gray-900 border border-gray-800 rounded-lg p-6">
          <p className="text-sm text-gray-400 mb-1">Domains</p>
          <p className="text-3xl font-bold text-white">{Object.keys(domains).length}</p>
        </div>
      </div>

      {/* Domain sections */}
      <div className="space-y-3">
        {Object.entries(domains).map(([domain, domainControls]) => {
          const expanded = expandedDomains.has(domain);
          const domainPass = domainControls.filter((c) => (c as any).status === 'pass').length;
          const domainPartial = domainControls.filter((c) => (c as any).status === 'partial').length;
          const domainScore = domainControls.length > 0 ? Math.round(((domainPass + 0.5 * domainPartial) / domainControls.length) * 100) : 0;

          return (
            <div key={domain} className="bg-gray-900 border border-gray-800 rounded-lg overflow-hidden">
              <button
                onClick={() => toggleDomain(domain)}
                className="w-full flex items-center justify-between p-4 hover:bg-gray-800/50 transition-colors"
              >
                <div className="flex items-center gap-3">
                  {expanded ? (
                    <ChevronDown className="w-5 h-5 text-gray-400" />
                  ) : (
                    <ChevronRight className="w-5 h-5 text-gray-400" />
                  )}
                  <span className="text-white font-medium">{domain}</span>
                  <span className="text-sm text-gray-500">({domainControls.length} controls)</span>
                </div>
                <div className="flex items-center gap-3">
                  <span
                    className={`text-sm font-medium ${
                      domainScore >= 80 ? 'text-green-400' : domainScore >= 60 ? 'text-yellow-400' : 'text-red-400'
                    }`}
                  >
                    {domainScore}%
                  </span>
                </div>
              </button>

              {expanded && (
                <div className="border-t border-gray-800">
                  {domainControls.map((control, i) => {
                    const status = (control as any).status || 'not_assessed';

                    return (
                      <button
                        key={control.id}
                        onClick={() => openControlDetail(control)}
                        className={`w-full text-left flex items-center justify-between px-6 py-3 hover:bg-gray-800/50 transition-colors ${
                          i > 0 ? 'border-t border-gray-800/50' : ''
                        }`}
                      >
                        <div className="flex items-center gap-3 min-w-0">
                          <span className="text-xs font-mono text-blue-400 whitespace-nowrap">
                            {control.control_id}
                          </span>
                          <span className="text-sm text-white truncate">{control.title}</span>
                          {(control as any).automated && (
                            <span className="flex items-center gap-1 text-xs text-purple-400 bg-purple-500/10 px-2 py-0.5 rounded-full whitespace-nowrap">
                              <Cpu className="w-3 h-3" /> Auto
                            </span>
                          )}
                        </div>
                        <div className="flex items-center gap-3 flex-shrink-0 ml-4">
                          <StatusBadge status={status} size="sm" />
                        </div>
                      </button>
                    );
                  })}
                </div>
              )}
            </div>
          );
        })}
      </div>

      {/* Control detail modal */}
      {selectedControl && (
        <div className="fixed inset-0 z-50 flex items-center justify-center px-4">
          <div className="fixed inset-0 bg-black/60" onClick={() => setSelectedControl(null)} />
          <div className="relative bg-gray-900 border border-gray-800 rounded-xl w-full max-w-lg p-6 max-h-[90vh] overflow-y-auto">
            <button
              onClick={() => setSelectedControl(null)}
              className="absolute top-4 right-4 text-gray-400 hover:text-white"
            >
              <X className="w-5 h-5" />
            </button>

            <h3 className="text-lg font-semibold text-white mb-1">{selectedControl.control_id}</h3>
            <p className="text-white mb-2">{selectedControl.title}</p>
            <p className="text-sm text-gray-400 mb-6">{selectedControl.description || 'No description'}</p>

            <div className="space-y-4">
              <div>
                <label className="block text-sm font-medium text-gray-300 mb-2">Status</label>
                <select
                  value={editStatus}
                  onChange={(e) => setEditStatus(e.target.value)}
                  className="w-full px-4 py-2.5 bg-gray-800 border border-gray-700 rounded-lg text-white focus:outline-none focus:ring-2 focus:ring-blue-500"
                >
                  <option value="pass">Pass</option>
                  <option value="fail">Fail</option>
                  <option value="partial">Partial</option>
                  <option value="not_assessed">Not Assessed</option>
                </select>
              </div>

              <div>
                <label className="block text-sm font-medium text-gray-300 mb-2">Evidence Type</label>
                <select
                  value={editEvidenceType}
                  onChange={(e) => setEditEvidenceType(e.target.value)}
                  className="w-full px-4 py-2.5 bg-gray-800 border border-gray-700 rounded-lg text-white focus:outline-none focus:ring-2 focus:ring-blue-500"
                >
                  <option value="manual">Manual</option>
                  <option value="automated">Automated</option>
                  <option value="hybrid">Hybrid</option>
                </select>
              </div>

              <div>
                <label className="block text-sm font-medium text-gray-300 mb-2">Notes</label>
                <textarea
                  value={editNotes}
                  onChange={(e) => setEditNotes(e.target.value)}
                  rows={3}
                  className="w-full px-4 py-2.5 bg-gray-800 border border-gray-700 rounded-lg text-white placeholder-gray-500 focus:outline-none focus:ring-2 focus:ring-blue-500 resize-none"
                  placeholder="Add notes..."
                />
              </div>

              <div className="flex gap-3 pt-2">
                <button
                  onClick={handleSave}
                  disabled={saving}
                  className="flex-1 py-2.5 bg-blue-600 hover:bg-blue-700 disabled:opacity-50 text-white font-medium rounded-lg transition-colors"
                >
                  {saving ? 'Saving...' : 'Save'}
                </button>
                <button
                  onClick={() => setSelectedControl(null)}
                  className="flex-1 py-2.5 bg-gray-800 hover:bg-gray-700 text-white font-medium rounded-lg transition-colors"
                >
                  Cancel
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
