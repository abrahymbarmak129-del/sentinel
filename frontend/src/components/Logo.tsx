import { Shield } from 'lucide-react';

export function Logo({ size = 32 }: { size?: number }) {
  return (
    <div className="flex items-center gap-2.5">
      <div
        className="relative flex items-center justify-center rounded-lg"
        style={{
          width: size,
          height: size,
          background: 'linear-gradient(135deg, #00d4ff 0%, #14b8a6 100%)',
          boxShadow: '0 4px 12px -2px rgba(0, 212, 255, 0.4)',
        }}
      >
        <Shield size={size * 0.6} className="text-[#001018]" strokeWidth={2.5} />
      </div>
      <div className="flex flex-col leading-none">
        <span className="text-sm font-bold text-gradient">SENTINEL</span>
        <span className="text-[10px] font-medium text-[#5a6a82] tracking-wider">SECURITY PLATFORM</span>
      </div>
    </div>
  );
}
