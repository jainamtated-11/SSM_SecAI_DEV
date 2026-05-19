'use client';

import { useEffect, useState, useCallback } from 'react';
import { api } from '@/lib/api';
import { AlertStats } from '@/lib/types';
import { Bell, BarChart3, ChevronLeft, ChevronRight, X, ExternalLink, Filter } from 'lucide-react';

interface AlertItem {
  id: number;
  wazuh_id: string;
  rule_id: string;
  rule_description: string | null;
  level: number;
  agent_id: string | null;
  agent_name: string | null;
  compliance_tags: Record<string, string[]> | null;
  timestamp: string | null;
}

const PAGE_SIZE = 20;

export default function AlertsPage() {
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [stats, setStats] = useState<AlertStats | null>(null);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [page, setPage] = useState(0);
  const [levelFilter, setLevelFilter] = useState<number | null>(null);
  const [selectedAlert, setSelectedAlert] = useState<AlertItem | null>(null);

  const fetchAlerts = useCallback(() => {
    setLoading(true);
    const params = new URLSearchParams();
    params.set('limit', String(PAGE_SIZE));
    params.set('offset', String(page * PAGE_SIZE));
    if (levelFilter !== null) params.set('level', String(levelFilter));

    Promise.all([
      api.getAlerts(params.toString()).then((data) => {
        setAlerts(data.items || []);
        setTotal(data.total || 0);
      }),
      page === 0 ? api.getAlertStats().then(setStats) : Promise.resolve(),
    ])
      .catch(() => {})
      .finally(() => setLoading(false));
  }, [page, levelFilter]);

  useEffect(() => {
    fetchAlerts();
  }, [fetchAlerts]);

  const getLevelColor = (level: number) => {
    if (level >= 12) return 'bg-red-500/20 text-red-400 border-red-500/30';
    if (level >= 10) return 'bg-red-500/15 text-red-400 border-red-500/20';
    if (level >= 7) return 'bg-yellow-500/20 text-yellow-400 border-yellow-500/30';
    if (level >= 4) return 'bg-blue-500/20 text-blue-400 border-blue-500/30';
    return 'bg-gray-500/20 text-gray-400 border-gray-500/30';
  };

  const getLevelLabel = (level: number) => {
    if (level >= 12) return 'Critical';
    if (level >= 10) return 'High';
    if (level >= 7) return 'Warning';
    if (level >= 4) return 'Info';
    return 'Low';
  };

  const totalPages = Math.ceil(total / PAGE_SIZE);

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Alerts</h1>
          <p className="text-gray-400 mt-1">{total} cached Wazuh alerts</p>
        </div>

        {/* Level filter */}
        <div className="flex items-center gap-2">
          <Filter className="w-4 h-4 text-gray-400" />
          <select
            value={levelFilter ?? ''}
            onChange={(e) => {
              setLevelFilter(e.target.value ? Number(e.target.value) : null);
              setPage(0);
            }}
            className="px-3 py-2 bg-gray-800 border border-gray-700 rounded-lg text-sm text-white focus:outline-none focus:ring-2 focus:ring-blue-500"
          >
            <option value="">All Levels</option>
            <option value="12">Critical (12+)</option>
            <option value="10">High (10+)</option>
            <option value="7">Warning (7+)</option>
            <option value="4">Info (4+)</option>
          </select>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-4 gap-6">
        {/* Alert list */}
        <div className="lg:col-span-3 space-y-3">
          {loading ? (
            <div className="flex items-center justify-center h-64">
              <div className="w-8 h-8 border-2 border-blue-500 border-t-transparent rounded-full animate-spin" />
            </div>
          ) : alerts.length === 0 ? (
            <div className="bg-gray-900 border border-gray-800 rounded-lg p-12 text-center text-gray-500">
              No alerts found
            </div>
          ) : (
            <>
              {alerts.map((alert) => (
                <button
                  key={alert.id}
                  onClick={() => setSelectedAlert(alert)}
                  className="w-full text-left bg-gray-900 border border-gray-800 rounded-lg p-4 hover:border-gray-600 transition-colors"
                >
                  <div className="flex items-start justify-between mb-2">
                    <div className="flex items-center gap-3">
                      <span
                        className={`text-xs font-medium px-2.5 py-1 rounded-full border ${getLevelColor(
                          alert.level
                        )}`}
                      >
                        Level {alert.level}
                      </span>
                      <span className="text-xs text-gray-500 font-mono">Rule {alert.rule_id}</span>
                    </div>
                    <span className="text-xs text-gray-500">
                      {alert.timestamp ? new Date(alert.timestamp).toLocaleString() : '—'}
                    </span>
                  </div>
                  <p className="text-sm text-white mb-2">{alert.rule_description || 'No description'}</p>
                  <div className="flex items-center gap-4 text-xs text-gray-500">
                    <span>Agent: <span className="text-gray-300">{alert.agent_name || '—'}</span></span>
                    <span>ID: <span className="text-gray-300">{alert.agent_id || '—'}</span></span>
                  </div>
                </button>
              ))}

              {/* Pagination */}
              {totalPages > 1 && (
                <div className="flex items-center justify-between pt-2">
                  <p className="text-sm text-gray-400">
                    Showing {page * PAGE_SIZE + 1}–{Math.min((page + 1) * PAGE_SIZE, total)} of {total}
                  </p>
                  <div className="flex items-center gap-2">
                    <button
                      onClick={() => setPage((p) => Math.max(0, p - 1))}
                      disabled={page === 0}
                      className="p-2 bg-gray-800 border border-gray-700 rounded-lg text-gray-400 hover:text-white disabled:opacity-30 disabled:cursor-not-allowed transition-colors"
                    >
                      <ChevronLeft className="w-4 h-4" />
                    </button>
                    <span className="text-sm text-gray-400 px-2">
                      Page {page + 1} of {totalPages}
                    </span>
                    <button
                      onClick={() => setPage((p) => Math.min(totalPages - 1, p + 1))}
                      disabled={page >= totalPages - 1}
                      className="p-2 bg-gray-800 border border-gray-700 rounded-lg text-gray-400 hover:text-white disabled:opacity-30 disabled:cursor-not-allowed transition-colors"
                    >
                      <ChevronRight className="w-4 h-4" />
                    </button>
                  </div>
                </div>
              )}
            </>
          )}
        </div>

        {/* Stats sidebar */}
        <div className="space-y-4">
          {/* By Level */}
          <div className="bg-gray-900 border border-gray-800 rounded-lg p-5">
            <div className="flex items-center gap-2 mb-4">
              <BarChart3 className="w-4 h-4 text-blue-400" />
              <h3 className="text-sm font-semibold text-white">By Level</h3>
            </div>
            <div className="space-y-2">
              {stats?.by_level &&
                (Array.isArray(stats.by_level) ? stats.by_level : [])
                  .sort((a: any, b: any) => b.level - a.level)
                  .map((item: any) => (
                    <button
                      key={item.level}
                      onClick={() => {
                        setLevelFilter(item.level);
                        setPage(0);
                      }}
                      className="w-full flex items-center justify-between hover:bg-gray-800/50 rounded px-1 py-0.5 transition-colors"
                    >
                      <span className={`text-xs px-2 py-0.5 rounded-full ${getLevelColor(item.level)}`}>
                        Level {item.level}
                      </span>
                      <span className="text-sm text-white font-medium">{item.count}</span>
                    </button>
                  ))}
            </div>
          </div>

          {/* By Agent */}
          <div className="bg-gray-900 border border-gray-800 rounded-lg p-5">
            <div className="flex items-center gap-2 mb-4">
              <Bell className="w-4 h-4 text-yellow-400" />
              <h3 className="text-sm font-semibold text-white">By Agent</h3>
            </div>
            <div className="space-y-2">
              {stats?.by_agent &&
                (Array.isArray(stats.by_agent) ? stats.by_agent : []).map((item: any) => (
                  <div key={item.agent} className="flex items-center justify-between">
                    <span className="text-sm text-gray-300 truncate mr-2">{item.agent}</span>
                    <span className="text-sm text-white font-medium">{item.count}</span>
                  </div>
                ))}
            </div>
          </div>

          {/* By Rule */}
          <div className="bg-gray-900 border border-gray-800 rounded-lg p-5">
            <div className="flex items-center gap-2 mb-4">
              <BarChart3 className="w-4 h-4 text-green-400" />
              <h3 className="text-sm font-semibold text-white">Top Rules</h3>
            </div>
            <div className="space-y-2">
              {stats?.by_rule &&
                (Array.isArray(stats.by_rule) ? stats.by_rule : [])
                  .sort((a: any, b: any) => b.count - a.count)
                  .slice(0, 10)
                  .map((item: any) => (
                    <div key={item.rule_id || item.rule} className="flex items-center justify-between">
                      <span className="text-xs text-gray-400 truncate mr-2">
                        {item.description || item.rule_id || item.rule}
                      </span>
                      <span className="text-sm text-white font-medium">{item.count}</span>
                    </div>
                  ))}
            </div>
          </div>
        </div>
      </div>

      {/* Alert Detail Modal */}
      {selectedAlert && (
        <div className="fixed inset-0 z-50 flex items-center justify-center px-4">
          <div className="fixed inset-0 bg-black/60" onClick={() => setSelectedAlert(null)} />
          <div className="relative bg-gray-900 border border-gray-800 rounded-xl w-full max-w-2xl p-6 max-h-[90vh] overflow-y-auto">
            <button
              onClick={() => setSelectedAlert(null)}
              className="absolute top-4 right-4 text-gray-400 hover:text-white"
            >
              <X className="w-5 h-5" />
            </button>

            {/* Header */}
            <div className="flex items-center gap-3 mb-4">
              <span
                className={`text-xs font-medium px-2.5 py-1 rounded-full border ${getLevelColor(
                  selectedAlert.level
                )}`}
              >
                {getLevelLabel(selectedAlert.level)} — Level {selectedAlert.level}
              </span>
              <span className="text-xs text-gray-500 font-mono">Rule {selectedAlert.rule_id}</span>
            </div>

            <h3 className="text-lg font-semibold text-white mb-1">
              {selectedAlert.rule_description || 'No description'}
            </h3>

            <p className="text-xs text-gray-500 mb-6">
              {selectedAlert.timestamp ? new Date(selectedAlert.timestamp).toLocaleString() : '—'}
            </p>

            {/* Details grid */}
            <div className="grid grid-cols-2 gap-4 mb-6">
              <div className="bg-gray-800/50 rounded-lg p-3">
                <p className="text-xs text-gray-400 mb-1">Agent</p>
                <p className="text-sm text-white">{selectedAlert.agent_name || '—'}</p>
              </div>
              <div className="bg-gray-800/50 rounded-lg p-3">
                <p className="text-xs text-gray-400 mb-1">Agent ID</p>
                <p className="text-sm text-white font-mono">{selectedAlert.agent_id || '—'}</p>
              </div>
              <div className="bg-gray-800/50 rounded-lg p-3">
                <p className="text-xs text-gray-400 mb-1">Wazuh Alert ID</p>
                <p className="text-sm text-white font-mono text-xs break-all">{selectedAlert.wazuh_id}</p>
              </div>
              <div className="bg-gray-800/50 rounded-lg p-3">
                <p className="text-xs text-gray-400 mb-1">Rule ID</p>
                <p className="text-sm text-white font-mono">{selectedAlert.rule_id}</p>
              </div>
            </div>

            {/* Compliance tags */}
            {selectedAlert.compliance_tags && Object.keys(selectedAlert.compliance_tags).length > 0 && (
              <div className="mb-6">
                <p className="text-sm font-medium text-gray-300 mb-3">Compliance Mappings</p>
                <div className="space-y-2">
                  {Object.entries(selectedAlert.compliance_tags).map(([framework, tags]) => (
                    <div key={framework} className="flex items-start gap-3">
                      <span className="text-xs font-mono text-blue-400 uppercase whitespace-nowrap mt-0.5">
                        {framework.replace(/_/g, ' ')}
                      </span>
                      <div className="flex flex-wrap gap-1.5">
                        {(Array.isArray(tags) ? tags : []).map((tag: string) => (
                          <span
                            key={tag}
                            className="text-xs px-2 py-0.5 bg-gray-800 border border-gray-700 rounded text-gray-300"
                          >
                            {tag}
                          </span>
                        ))}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Actions */}
            <div className="border-t border-gray-800 pt-4">
              <p className="text-sm font-medium text-gray-300 mb-3">Actions</p>
              <div className="flex flex-wrap gap-3">
                <a
                  href={`https://192.168.56.2/app/wz#/manager/?tab=general&redirectRule=${selectedAlert.rule_id}`}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="flex items-center gap-2 px-4 py-2 bg-blue-600 hover:bg-blue-700 text-white text-sm font-medium rounded-lg transition-colors"
                >
                  <ExternalLink className="w-4 h-4" />
                  View in Wazuh
                </a>
                <button
                  onClick={() => {
                    navigator.clipboard.writeText(JSON.stringify(selectedAlert, null, 2));
                  }}
                  className="px-4 py-2 bg-gray-800 hover:bg-gray-700 text-white text-sm font-medium rounded-lg transition-colors"
                >
                  Copy JSON
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
