import type { TrailPoint } from '@/hooks/useRadar';

/**
 * The sweep disc, drawn once and used by both radar surfaces.
 *
 * The beam is where the servo is right now. The red marks are the places the
 * sonar actually found something: one per reading that came back with hit true,
 * at that reading's angle and distance, fading with age so the disc clears itself
 * instead of either blinking off or lying about what is there now.
 *
 * Nothing on this drawing is invented: every mark is a reading the page received.
 */

const CX = 180;
const CY = 168;
const R = 148;
const VIEW_W = 360;
const VIEW_H = 196;

export function markOpacity(at: number, now: number): number {
  const age = Math.max(0, now - at);
  if (age <= 2_000) return 1;
  if (age >= 20_000) return 0;
  return 1 - (age - 2_000) / 18_000;
}

export function SweepDial({
  angle,
  distanceCm,
  rangeCm,
  inRange,
  fresh,
  hasReading,
  tone,
  points,
  now,
  width = 360,
}: {
  angle: number | null;
  distanceCm: number | null;
  rangeCm: number | null;
  inRange: boolean;
  fresh: boolean;
  hasReading: boolean;
  tone: string;
  points: TrailPoint[];
  now: number;
  width?: number;
}) {
  const maxRange = Math.max(rangeCm ?? 40, 100);
  const beamAngle = angle ?? 90;
  const radians = (beamAngle * Math.PI) / 180;
  const beamX = CX - R * Math.cos(radians);
  const beamY = CY - R * Math.sin(radians);

  const dotRadius =
    fresh && distanceCm !== null && distanceCm < 900
      ? Math.max(6, Math.min(R, (distanceCm / maxRange) * R))
      : null;

  return (
    <svg
      width={width}
      height={(width * VIEW_H) / VIEW_W}
      viewBox={`0 0 ${VIEW_W} ${VIEW_H}`}
      role="img"
      aria-label="radar sweep with detection marks"
    >
      {/* the half circle the servo covers */}
      <path
        d={`M${CX - R} ${CY} A${R} ${R} 0 0 1 ${CX + R} ${CY}`}
        fill="none"
        stroke={`${tone}55`}
        strokeWidth="1.5"
      />
      {[0.33, 0.66].map((f) => (
        <path
          key={f}
          d={`M${CX - R * f} ${CY} A${R * f} ${R * f} 0 0 1 ${CX + R * f} ${CY}`}
          fill="none"
          stroke="#1e2a3a"
          strokeWidth="1"
        />
      ))}
      {[0, 30, 60, 90, 120, 150, 180].map((deg) => {
        const rad = (deg * Math.PI) / 180;
        return (
          <line
            key={deg}
            x1={CX - (R - 8) * Math.cos(rad)}
            y1={CY - (R - 8) * Math.sin(rad)}
            x2={CX - R * Math.cos(rad)}
            y2={CY - R * Math.sin(rad)}
            stroke="#283649"
            strokeWidth="1"
          />
        );
      })}
      <line x1={CX - R} y1={CY} x2={CX + R} y2={CY} stroke="#283649" strokeWidth="1" />

      {/* where the sonar found something, oldest faded furthest */}
      {points.map((point) => {
        const opacity = markOpacity(point.at, now);
        if (opacity <= 0.02) return null;
        const rad = (point.angle * Math.PI) / 180;
        const radius =
          point.distanceCm === null || point.distanceCm >= 900
            ? R
            : Math.max(6, Math.min(R, (point.distanceCm / maxRange) * R));
        const x = CX - radius * Math.cos(rad);
        const y = CY - radius * Math.sin(rad);
        return (
          <g key={point.id} opacity={opacity}>
            <circle cx={x} cy={y} r="7" fill="#dc262633" />
            <circle cx={x} cy={y} r="3.2" fill="#dc2626" />
          </g>
        );
      })}

      {/* the beam, at the angle the servo reported */}
      {hasReading && (
        <line
          x1={CX}
          y1={CY}
          x2={beamX}
          y2={beamY}
          stroke={tone}
          strokeWidth={inRange ? 3 : 2}
          opacity={fresh ? 0.95 : 0.35}
          strokeLinecap="round"
        />
      )}
      <circle cx={CX} cy={CY} r="4" fill={tone} opacity={fresh ? 1 : 0.4} />

      {dotRadius !== null && (
        <>
          <circle
            cx={CX - dotRadius * Math.cos(radians)}
            cy={CY - dotRadius * Math.sin(radians)}
            r="7"
            fill={`${tone}33`}
          />
          <circle
            cx={CX - dotRadius * Math.cos(radians)}
            cy={CY - dotRadius * Math.sin(radians)}
            r="3.5"
            fill={tone}
          />
        </>
      )}

      <text x={CX - R} y={CY + 18} fill="#5a6a82" fontSize="10" fontFamily="monospace">
        0°
      </text>
      <text x={CX - 12} y={CY + 18} fill="#5a6a82" fontSize="10" fontFamily="monospace">
        90°
      </text>
      <text x={CX + R - 14} y={CY + 18} fill="#5a6a82" fontSize="10" fontFamily="monospace">
        180°
      </text>
    </svg>
  );
}
