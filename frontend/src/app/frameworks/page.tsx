'use client';

import { useEffect, useState } from 'react';
import Link from 'next/link';
import { api } from '@/lib/api';
import { FrameworkScore } from '@/lib/types';
import { Shield, ChevronRight } from 'lucide-react';

export default function FrameworksPage() {
  const [frameworks, setFrameworks] = useState<FrameworkScore[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api
      .getFrameworks()
      .then((data) => setFrameworks(data.items || data))
      .catch(() => {})
      .finally(() => setLoading(false));
  }, []);

  if (loading) {
    return (
      <div className="flex items-center justify-center h-64">
        <div className="w-8 h-8 border-2 border-blue-500 border-t-transparent rounded-full animate-spin" />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">Frameworks</h1>
        <p className="text-gray-400 mt-1">Compliance frameworks and their assessment status</p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-5">
        {frameworks.map((fw) => {
          const scoreColor =
            fw.score >= 80 ? 'text-green-400' : fw.score >= 60 ? 'text-yellow-400' : 'text-red-400';

          return (
            <Link
              key={fw.id}
              href={`/frameworks/${fw.id}`}
              className="group bg-gray-900 border border-gray-800 rounded-lg p-6 hover:border-gray-700 transition-colors"
            >
              <div className="flex items-start justify-between mb-4">
                <div className="flex items-center gap-3">
                  <div className="w-10 h-10 bg-blue-600/20 rounded-lg flex items-center justify-center">
                    <Shield className="w-5 h-5 text-blue-400" />
                  </div>
                  <div>
                    <h3 className="text-white font-semibold">{fw.name}</h3>
                    <p className="text-gray-500 text-sm">{fw.version}</p>
                  </div>
                </div>
                <ChevronRight className="w-5 h-5 text-gray-600 group-hover:text-gray-400 transition-colors" />
              </div>

              {/* Score */}
              <div className="mb-4">
                <div className="flex items-end justify-between mb-2">
                  <span className="text-sm text-gray-400">Compliance Score</span>
                  <span className={`text-2xl font-bold ${scoreColor}`}>{Math.round(fw.score)}%</span>
                </div>
                <div className="w-full h-2 bg-gray-800 rounded-full overflow-hidden">
                  <div
                    className={`h-full rounded-full transition-all duration-700 ${
                      fw.score >= 80 ? 'bg-green-500' : fw.score >= 60 ? 'bg-yellow-500' : 'bg-red-500'
                    }`}
                    style={{ width: `${fw.score}%` }}
                  />
                </div>
              </div>

              {/* Stats */}
              <div className="grid grid-cols-4 gap-2 text-center">
                <div className="bg-gray-950 rounded-lg py-2">
                  <p className="text-lg font-semibold text-white">{fw.total_controls}</p>
                  <p className="text-xs text-gray-500">Total</p>
                </div>
                <div className="bg-gray-950 rounded-lg py-2">
                  <p className="text-lg font-semibold text-green-400">{fw.pass}</p>
                  <p className="text-xs text-gray-500">Pass</p>
                </div>
                <div className="bg-gray-950 rounded-lg py-2">
                  <p className="text-lg font-semibold text-red-400">{fw.fail}</p>
                  <p className="text-xs text-gray-500">Fail</p>
                </div>
                <div className="bg-gray-950 rounded-lg py-2">
                  <p className="text-lg font-semibold text-yellow-400">{fw.partial}</p>
                  <p className="text-xs text-gray-500">Partial</p>
                </div>
              </div>
            </Link>
          );
        })}
      </div>
    </div>
  );
}
