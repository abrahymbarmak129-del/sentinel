import type { ReactNode } from 'react';
import { TrendingUp, TrendingDown } from 'lucide-react';

interface StatCardProps {
  label: string;
  value: ReactNode;
  icon: ReactNode;
  accentColor?: string;
  trend?: { value: number; up: boolean };
  subtitle?: string;
}

export function StatCard({ label, value, icon, accentColor = '#00d4ff', trend, subtitle }: StatCardProps) {
  return (
    <div className="card card-glow p-5 animate-fade-in">
      <div className="flex items-start justify-between">
        <div className="flex flex-col gap-1">
          <span className="text-xs font-medium text-[#8b9bb4] uppercase tracking-wider">{label}</span>
          <span className="text-2xl font-bold text-[#e6edf5] font-mono">{value}</span>
          {subtitle && <span className="text-xs text-[#5a6a82]">{subtitle}</span>}
        </div>
        <div
          className="flex items-center justify-center rounded-lg p-2.5"
          style={{ background: `${accentColor}1a`, color: accentColor }}
        >
          {icon}
        </div>
      </div>
      {trend && (
        <div className="mt-3 flex items-center gap-1.5 text-xs">
          {trend.up ? (
            <TrendingUp size={14} className="text-success" />
          ) : (
            <TrendingDown size={14} className="text-error" />
          )}
          <span className={trend.up ? 'text-success' : 'text-error'}>
            {trend.value}%
          </span>
          <span className="text-[#5a6a82]">vs last period</span>
        </div>
      )}
    </div>
  );
}
