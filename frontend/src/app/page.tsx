'use client';

import { useEffect, useState } from 'react';
import { api } from '@/lib/api';
import { DashboardData } from '@/lib/types';
import ScoreCard from '@/components/ScoreCard';
import StatusBadge from '@/components/StatusBadge';
import { AlertTriangle, Bell, TrendingUp } from 'lucide-react';
import {
  LineChart,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
} from 'recharts';

export default function DashboardPage() {
  const [data, setData] = useState<DashboardData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    api
      .getDashboard()
      .then(setData)
      .catch((err) => setError(err.message))
      .finally(() => setLoading(false));
  }, []);

  if (loading) {
    return (
      <div className="flex items-center justify-center h-64">
        <div className="w-8 h-8 border-2 border-blue-500 border-t-transparent rounded-full animate-spin" />
      </div>
    );
  }

  if (error) {
    return (
      <div className="bg-red-500/10 border border-red-500/30 rounded-lg p-4 text-red-400">
        Failed to load dashboard: {error}
      </div>
    );
  }

  if (!data) return null;

  // Build chart data from framework scores
  const chartData = (data.framework_scores || []).map((f: any) => ({
    name: (f.framework_name || f.name || '').length > 12 ? (f.framework_name || f.name || '').substring(0, 12) + '...' : (f.framework_name || f.name || ''),
    score: f.score,
  }));

  // Score cards: overall + top 3 frameworks
  const scoreCards = [
    { label: 'Overall Score', score: data.overall_score, subtitle: 'All frameworks combined' },
    ...(data.framework_scores || []).slice(0, 3).map((f: any) => ({
      label: f.framework_name || f.name || 'Framework',
      score: f.score,
      subtitle: `${f.total_controls} controls`,
    })),
  ];

  return (
    <div className="space-y-6">
      {/* Header */}
      <div>
        <h1 className="text-2xl font-bold text-white">Dashboard</h1>
        <p className="text-gray-400 mt-1">Compliance overview and security posture</p>
      </div>

      {/* Score Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
        {scoreCards.map((card, i) => (
          <ScoreCard key={i} label={card.label} score={card.score} subtitle={card.subtitle} />
        ))}
      </div>

      {/* Compliance Chart */}
      <div className="bg-gray-900 border border-gray-800 rounded-lg p-6">
        <div className="flex items-center gap-2 mb-4">
          <TrendingUp className="w-5 h-5 text-blue-400" />
          <h2 className="text-lg font-semibold text-white">Framework Compliance Scores</h2>
        </div>
        <div className="h-72">
          <ResponsiveContainer width="100%" height="100%">
            <LineChart data={chartData}>
              <CartesianGrid strokeDasharray="3 3" stroke="#1F2937" />
              <XAxis dataKey="name" stroke="#6B7280" fontSize={12} />
              <YAxis stroke="#6B7280" fontSize={12} domain={[0, 100]} />
              <Tooltip
                contentStyle={{
                  backgroundColor: '#111827',
                  border: '1px solid #1F2937',
                  borderRadius: '8px',
                  color: '#fff',
                }}
              />
              <Line
                type="monotone"
                dataKey="score"
                stroke="#3B82F6"
                strokeWidth={2}
                dot={{ fill: '#3B82F6', r: 5 }}
                activeDot={{ r: 7 }}
              />
            </LineChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Bottom row: Violations + Alerts */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Top Violations */}
        <div className="bg-gray-900 border border-gray-800 rounded-lg p-6">
          <div className="flex items-center gap-2 mb-4">
            <AlertTriangle className="w-5 h-5 text-red-400" />
            <h2 className="text-lg font-semibold text-white">Top Violations</h2>
          </div>
          <div className="space-y-3">
            {(data.top_violations || []).length === 0 ? (
              <p className="text-gray-500 text-sm">No violations found</p>
            ) : (
              (data.top_violations || []).map((v: any, i: number) => (
                <div
                  key={i}
                  className="flex items-center justify-between p-3 bg-gray-950 rounded-lg border border-gray-800"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="text-xs font-mono text-blue-400">{v.control_id}</span>
                      <span className="text-xs text-gray-500">{v.framework}</span>
                    </div>
                    <p className="text-sm text-white mt-1 truncate">{v.title}</p>
                  </div>
                  <StatusBadge status="fail" size="sm" />
                </div>
              ))
            )}
          </div>
        </div>

        {/* Recent Alerts */}
        <div className="bg-gray-900 border border-gray-800 rounded-lg p-6">
          <div className="flex items-center gap-2 mb-4">
            <Bell className="w-5 h-5 text-yellow-400" />
            <h2 className="text-lg font-semibold text-white">Recent Alerts</h2>
          </div>
          <div className="space-y-3">
            {(data.recent_alerts || []).length === 0 ? (
              <p className="text-gray-500 text-sm">No recent alerts</p>
            ) : (
              (data.recent_alerts || []).map((alert: any, i: number) => (
                <div
                  key={i}
                  className="p-3 bg-gray-950 rounded-lg border border-gray-800"
                >
                  <div className="flex items-center justify-between mb-1">
                    <span
                      className={`text-xs font-medium px-2 py-0.5 rounded-full ${
                        alert.rule_level >= 10
                          ? 'bg-red-500/20 text-red-400'
                          : alert.rule_level >= 7
                          ? 'bg-yellow-500/20 text-yellow-400'
                          : 'bg-blue-500/20 text-blue-400'
                      }`}
                    >
                      Level {alert.rule_level}
                    </span>
                    <span className="text-xs text-gray-500">
                      {new Date(alert.timestamp).toLocaleString()}
                    </span>
                  </div>
                  <p className="text-sm text-white truncate">{alert.rule_description}</p>
                  <p className="text-xs text-gray-500 mt-1">Agent: {alert.agent_name}</p>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
