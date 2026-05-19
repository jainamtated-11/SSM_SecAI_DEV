'use client';

interface StatusBadgeProps {
  status: string;
  size?: 'sm' | 'md';
}

const statusConfig: Record<string, { bg: string; text: string; label: string }> = {
  pass: { bg: 'bg-green-500/20', text: 'text-green-400', label: 'Pass' },
  fail: { bg: 'bg-red-500/20', text: 'text-red-400', label: 'Fail' },
  partial: { bg: 'bg-yellow-500/20', text: 'text-yellow-400', label: 'Partial' },
  not_assessed: { bg: 'bg-gray-500/20', text: 'text-gray-400', label: 'Not Assessed' },
};

export default function StatusBadge({ status, size = 'md' }: StatusBadgeProps) {
  const config = statusConfig[status] || statusConfig.not_assessed;
  const sizeClasses = size === 'sm' ? 'text-xs px-2 py-0.5' : 'text-sm px-3 py-1';

  return (
    <span className={`inline-flex items-center rounded-full font-medium ${config.bg} ${config.text} ${sizeClasses}`}>
      {config.label}
    </span>
  );
}
