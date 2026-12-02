interface BarChartProps {
  data: { label: string; value: number; color?: string }[];
  height?: number;
}

export function BarChart({ data, height = 180 }: BarChartProps) {
  const max = Math.max(...data.map((d) => d.value), 1);
  return (
    <div className="w-full">
      <div className="flex items-end justify-between gap-2" style={{ height }}>
        {data.map((d, i) => {
          const barHeight = (d.value / max) * (height - 30);
          return (
            <div key={i} className="flex flex-1 flex-col items-center justify-end gap-2">
              <span className="text-xs font-mono text-[#8b9bb4]">{d.value}</span>
              <div
                className="w-full max-w-[48px] rounded-t-md transition-all duration-300 hover:opacity-80"
                style={{
                  height: Math.max(barHeight, 2),
                  background: d.color
                    ? `linear-gradient(180deg, ${d.color} 0%, ${d.color}55 100%)`
                    : 'linear-gradient(180deg, #00d4ff 0%, #00d4ff33 100%)',
                  boxShadow: `0 0 12px -2px ${d.color ?? '#00d4ff'}66`,
                }}
              />
            </div>
          );
        })}
      </div>
      <div className="flex items-center justify-between gap-2 mt-2">
        {data.map((d, i) => (
          <div key={i} className="flex-1 text-center">
            <span className="text-[10px] text-[#5a6a82] truncate block">{d.label}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

interface DonutChartProps {
  data: { label: string; value: number; color: string }[];
  size?: number;
}

export function DonutChart({ data, size = 160 }: DonutChartProps) {
  const total = data.reduce((s, d) => s + d.value, 0);
  const radius = size / 2;
  const stroke = 16;
  const innerRadius = radius - stroke;
  const circumference = 2 * Math.PI * innerRadius;
  let offset = 0;

  if (total === 0) {
    return (
      <div className="flex flex-col items-center gap-3">
        <div
          className="rounded-full border-4 border-white/5 flex items-center justify-center text-[#5a6a82] text-xs"
          style={{ width: size, height: size }}
        >
          No data
        </div>
      </div>
    );
  }

  return (
    <div className="flex flex-col items-center gap-4 sm:flex-row sm:items-center">
      <div className="relative" style={{ width: size, height: size }}>
        <svg width={size} height={size} className="-rotate-90">
          <circle
            cx={radius}
            cy={radius}
            r={innerRadius}
            fill="none"
            stroke="rgba(255,255,255,0.05)"
            strokeWidth={stroke}
          />
          {data.map((d, i) => {
            const fraction = d.value / total;
            const dash = fraction * circumference;
            const circle = (
              <circle
                key={i}
                cx={radius}
                cy={radius}
                r={innerRadius}
                fill="none"
                stroke={d.color}
                strokeWidth={stroke}
                strokeDasharray={`${dash} ${circumference - dash}`}
                strokeDashoffset={-offset}
                strokeLinecap="round"
                style={{ transition: 'stroke-dasharray 0.5s ease' }}
              />
            );
            offset += dash;
            return circle;
          })}
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className="text-xl font-bold font-mono text-[#e6edf5]">{total}</span>
          <span className="text-[10px] text-[#5a6a82] uppercase tracking-wider">Total</span>
        </div>
      </div>
      <div className="flex flex-col gap-2">
        {data.map((d, i) => (
          <div key={i} className="flex items-center gap-2 text-xs">
            <span className="w-3 h-3 rounded-sm" style={{ background: d.color }} />
            <span className="text-[#8b9bb4]">{d.label}</span>
            <span className="text-[#e6edf5] font-mono ml-auto">{d.value}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

interface SparklineProps {
  data: number[];
  color?: string;
  height?: number;
  width?: number;
}

export function Sparkline({ data, color = '#00d4ff', height = 40, width = 120 }: SparklineProps) {
  if (data.length === 0) {
    return <div style={{ height, width }} />;
  }
  const max = Math.max(...data, 1);
  const min = Math.min(...data, 0);
  const range = max - min || 1;
  const step = width / Math.max(data.length - 1, 1);
  const points = data
    .map((v, i) => {
      const x = i * step;
      const y = height - ((v - min) / range) * (height - 4) - 2;
      return `${x},${y}`;
    })
    .join(' ');

  return (
    <svg width={width} height={height} className="overflow-visible">
      <defs>
        <linearGradient id={`spark-${color.replace('#', '')}`} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor={color} stopOpacity="0.3" />
          <stop offset="100%" stopColor={color} stopOpacity="0" />
        </linearGradient>
      </defs>
      <polyline
        points={`0,${height} ${points} ${width},${height}`}
        fill={`url(#spark-${color.replace('#', '')})`}
        stroke="none"
      />
      <polyline
        points={points}
        fill="none"
        stroke={color}
        strokeWidth="1.5"
        strokeLinejoin="round"
        strokeLinecap="round"
      />
    </svg>
  );
}
