'use client';

interface ScoreCardProps {
  label: string;
  score: number;
  subtitle?: string;
}

export default function ScoreCard({ label, score, subtitle }: ScoreCardProps) {
  const radius = 40;
  const circumference = 2 * Math.PI * radius;
  const progress = (score / 100) * circumference;
  const color = score >= 80 ? '#22C55E' : score >= 60 ? '#EAB308' : '#EF4444';

  return (
    <div className="bg-gray-900 border border-gray-800 rounded-lg p-6 flex items-center gap-5">
      <div className="relative flex-shrink-0">
        <svg width="96" height="96" viewBox="0 0 96 96">
          <circle
            cx="48"
            cy="48"
            r={radius}
            fill="none"
            stroke="#1F2937"
            strokeWidth="8"
          />
          <circle
            cx="48"
            cy="48"
            r={radius}
            fill="none"
            stroke={color}
            strokeWidth="8"
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={circumference - progress}
            transform="rotate(-90 48 48)"
            className="transition-all duration-700 ease-out"
          />
        </svg>
        <div className="absolute inset-0 flex items-center justify-center">
          <span className="text-xl font-bold text-white">{Math.round(score)}%</span>
        </div>
      </div>
      <div className="min-w-0">
        <h3 className="text-white font-semibold text-lg truncate">{label}</h3>
        {subtitle && <p className="text-gray-400 text-sm mt-1">{subtitle}</p>}
      </div>
    </div>
  );
}
