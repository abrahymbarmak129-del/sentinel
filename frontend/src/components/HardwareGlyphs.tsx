/**
 * The drawings for Hardware Thertix.
 *
 * One hand-drawn glyph per physical thing, in the console's own language: a
 * single cyan line on the dark panel, rounded caps, 2px stroke, drawn on the
 * same 64x64 grid so the six read as one family. They are line art on purpose:
 * they stay legible at the 48px tile size the page uses, and they inherit
 * `currentColor` so each panel can tint its own glyph with its accent.
 */

const ink = {
  fill: 'none',
  stroke: 'currentColor',
  strokeWidth: 2,
  strokeLinecap: 'round' as const,
  strokeLinejoin: 'round' as const,
};

const faint = { ...ink, strokeWidth: 1.2, opacity: 0.55 };

interface GlyphProps {
  size?: number;
  className?: string;
}

function Frame({ size = 48, className, children }: GlyphProps & { children: React.ReactNode }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 64 64"
      role="img"
      aria-hidden="true"
      className={className}
    >
      {children}
    </svg>
  );
}

/** Display board: LCD 16x2, two OLEDs, three LEDs, a buzzer and the three buttons. */
export function DisplayBoardGlyph({ size, className }: GlyphProps) {
  return (
    <Frame size={size} className={className}>
      <g {...ink}>
        <rect x="7" y="12" width="50" height="38" rx="3" />
        {/* the LCD, with two rows of text */}
        <rect x="12" y="18" width="24" height="13" rx="1.5" />
        <path d="M15 22.5h14M15 26.5h10" {...faint} />
        {/* the two OLEDs */}
        <circle cx="45" cy="22" r="4.5" />
        <path d="M42.5 22h5" {...faint} />
        <circle cx="45" cy="32" r="4.5" />
        <path d="M43 33.5l1.6-2 1.4 1.2 1.6-2" {...faint} />
        {/* the three LEDs */}
        <circle cx="15" cy="39" r="1.8" />
        <circle cx="21" cy="39" r="1.8" />
        <circle cx="27" cy="39" r="1.8" />
        {/* the buzzer */}
        <path d="M35 41.5a3.5 3.5 0 0 1 7 0z" />
        <path d="M45 38.5a6 6 0 0 1 0 6M48 36.5a9 9 0 0 1 0 10" {...faint} />
        {/* legs */}
        <path d="M17 50v6M47 50v6" />
      </g>
    </Frame>
  );
}

/** Vault: the safe door, its keypad, the handle, and the PIR watching the room. */
export function VaultGlyph({ size, className }: GlyphProps) {
  return (
    <Frame size={size} className={className}>
      <g {...ink}>
        <rect x="9" y="15" width="46" height="40" rx="3" />
        <rect x="13" y="19" width="38" height="32" rx="2" />
        {/* keypad: four rows of three */}
        {[0, 1, 2].map((c) =>
          [0, 1, 2, 3].map((r) => (
            <rect
              key={`${c}-${r}`}
              x={18 + c * 5}
              y={24 + r * 5.4}
              width="3.2"
              height="3.2"
              rx="0.8"
              {...faint}
            />
          ))
        )}
        {/* handle */}
        <circle cx="42" cy="35" r="4" />
        <path d="M42 31v-2" />
        {/* PIR: the sensor at the top right, with its field */}
        <circle cx="42" cy="24" r="2.4" />
        <path d="M46 20.5a6 6 0 0 1 0 7M49 18a9.5 9.5 0 0 1 0 12" {...faint} />
        {/* feet */}
        <path d="M14 55h6M44 55h6" />
      </g>
    </Frame>
  );
}

/** Radar: the doppler sensor on the safe, its field, and the sweep. */
export function RadarGlyph({ size, className }: GlyphProps) {
  return (
    <Frame size={size} className={className}>
      <g {...ink}>
        <circle cx="26" cy="30" r="2.6" />
        {/* the field, three arcs out from the sensor */}
        <path d="M26 30 44 12" {...faint} />
        <path d="M34 24a12 12 0 0 1 3 8" />
        <path d="M39 19a19 19 0 0 1 5 13" />
        <path d="M44 15a26 26 0 0 1 7 17" />
        {/* the board it sits on */}
        <rect x="14" y="40" width="26" height="12" rx="2" />
        <path d="M19 46h3M25 46h3M31 46h3" {...faint} />
        <path d="M26 36v4" />
        <circle cx="20" cy="46" r="1.2" />
        {/* antenna */}
        <path d="M37 40V30" />
        <circle cx="37" cy="28" r="1.6" />
      </g>
    </Frame>
  );
}

/** Helicopter: the toy, seen from the side. An object the console would drive. */
export function HelicopterGlyph({ size, className }: GlyphProps) {
  return (
    <Frame size={size} className={className}>
      <g {...ink}>
        {/* rotor */}
        <path d="M14 20h30" />
        <path d="M14 20l-4-2M44 20l4-2" {...faint} />
        <path d="M29 20v6" />
        {/* cabin */}
        <path d="M22 26h13a6 6 0 0 1 6 6v3a5 5 0 0 1-5 5H25a5 5 0 0 1-5-5v-3a6 6 0 0 1 2-6z" />
        <path d="M25 29h6" {...faint} />
        {/* tail boom and tail rotor */}
        <path d="M41 34h11" />
        <path d="M52 30v9" />
        <path d="M49 34.5l6-2M49 34.5l6 2" {...faint} />
        {/* skids */}
        <path d="M23 40v4M35 40v4" />
        <path d="M18 44h22" />
      </g>
    </Frame>
  );
}

/** Both cars share one chassis so they read as brothers: two decks, four wheels. */
function Chassis() {
  return (
    <g {...ink}>
      {/* upper deck */}
      <rect x="9" y="28" width="46" height="7" rx="2" />
      {/* lower deck */}
      <rect x="12" y="39" width="40" height="6" rx="2" />
      {/* the spacers between the decks */}
      <path d="M17 35v4M32 35v4M47 35v4" {...faint} />
      {/* wheels */}
      <circle cx="19" cy="50" r="5.5" />
      <circle cx="19" cy="50" r="1.6" {...faint} />
      <circle cx="45" cy="50" r="5.5" />
      <circle cx="45" cy="50" r="1.6" {...faint} />
    </g>
  );
}

/** Fire car: the chassis with its water cannon and a drop. */
export function FireCarGlyph({ size, className }: GlyphProps) {
  return (
    <Frame size={size} className={className}>
      <Chassis />
      <g {...ink}>
        {/* water cannon, aimed up and to the right, with the spray coming off it */}
        <path d="M25 27v-6h7l11-7" />
        <path d="M43 14l4-3M43 14l3 3.5" />
        <path d="M50 9l3.5-1.5M50.5 12.5l3.5-.5M47.5 6l2.5-1.5" {...faint} />
        {/* a drop, in case the spray is not enough */}
        <path d="M52 18c1.4 1.8 2.1 2.9 2.1 3.7a2.1 2.1 0 0 1-4.2 0c0-.8.7-1.9 2.1-3.7z" {...faint} />
        {/* tank on the deck */}
        <rect x="33" y="20" width="12" height="7" rx="2" />
        {/* light bar */}
        <path d="M16 25h6" />
        <circle cx="16" cy="23" r="1.4" />
        <circle cx="22" cy="23" r="1.4" />
      </g>
    </Frame>
  );
}

/** Cannon car: the same chassis, carrying the servo turret and its long barrel. */
export function CannonCarGlyph({ size, className }: GlyphProps) {
  return (
    <Frame size={size} className={className}>
      <Chassis />
      <g {...ink}>
        {/* turret base and yoke */}
        <path d="M26 27v-4h10v4" />
        <path d="M27 23v-4M35 23v-4" />
        {/* the barrel, long and level, on its trunnion */}
        <path d="M29 15h12l11-3" />
        <path d="M29 19h12l11 3" />
        <path d="M52 11v8" />
        <circle cx="31" cy="17" r="2.2" />
        {/* the servo under the yoke */}
        <rect x="30" y="8" width="6" height="4" rx="1" {...faint} />
        {/* breadboard on the deck */}
        <rect x="40" y="20" width="9" height="6" rx="1" {...faint} />
        <path d="M42 22v2M44.5 22v2M47 22v2" {...faint} />
      </g>
    </Frame>
  );
}
