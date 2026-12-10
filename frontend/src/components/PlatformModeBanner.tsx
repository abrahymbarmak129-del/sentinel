import { ShieldAlert, Wrench } from 'lucide-react';
import { usePlatformMode, type PlatformMode } from '@/hooks/usePlatformMode';
import { timeAgo } from '@/lib/format';

/**
 * Shows on every page while a station has put the platform into hunting or
 * maintenance. Hidden when the mode is normal.
 */
export function PlatformModeBanner() {
  const state = usePlatformMode();
  return <PlatformModeBannerView {...state} />;
}

interface BannerViewProps {
  mode: PlatformMode;
  changedAt: string | null;
  station: string | null;
  reason: string | null;
  loading?: boolean;
}

export function PlatformModeBannerView({ mode, changedAt, station, reason }: BannerViewProps) {
  if (mode === 'normal') return null;

  const hunting = mode === 'hunting';
  const accent = hunting ? '#f59e0b' : '#ef4444';
  const Icon = hunting ? ShieldAlert : Wrench;

  return (
    <div
      className="mb-4 flex items-start gap-3 rounded-lg border px-4 py-3"
      style={{ borderColor: `${accent}66`, backgroundColor: `${accent}14` }}
    >
      <div className="flex items-center gap-2 mt-0.5">
        <span
          className="w-2.5 h-2.5 rounded-full animate-pulse"
          style={{ backgroundColor: accent }}
        />
        <Icon size={16} style={{ color: accent }} />
      </div>
      <div className="flex-1 min-w-0">
        <div className="flex items-center gap-2 flex-wrap">
          <span
            className="text-sm font-bold tracking-wide"
            style={{ color: accent }}
          >
            {hunting ? 'SUSPECTED ATTACK · HUNTING' : 'PLATFORM IN MAINTENANCE'}
          </span>
          {station && (
            <span className="text-[10px] font-mono text-[#8b9bb4] border border-border-subtle rounded px-1.5 py-0.5">
              {station}
            </span>
          )}
          {changedAt && (
            <span className="text-[10px] text-[#5a6a82]">since {timeAgo(changedAt)}</span>
          )}
        </div>
        <p className="text-xs text-[#8b9bb4] mt-1">
          {reason ||
            (hunting
              ? 'A station reported a suspected attack. The platform is checking it.'
              : 'The platform is paused from the station. Press NORMAL on the station to bring it back.')}
        </p>
      </div>
    </div>
  );
}
