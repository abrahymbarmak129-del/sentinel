import { Cable, Usb, TriangleAlert, CircleCheck, CircleSlash } from 'lucide-react';
import type { SerialStation } from '@/hooks/useSerialStation';
import { SERIAL_BAUD_RATE, SERIAL_STALL_MS } from '@/hooks/useSerialStation';

/**
 * The one control that turns the cable into a data path.
 *
 * It says four things and nothing more: whether the port is open, which port it
 * is, how fresh the last line is, and what is stopping it when something is. The
 * stream only exists while this tab is open, so the note says that out loud
 * instead of letting a closed tab look like a stopped servo.
 */
const STATUS_TEXT: Record<SerialStation['status'], string> = {
  unsupported: 'no Web Serial in this browser',
  idle: 'not connected',
  connecting: 'opening the port…',
  connected: 'connected',
  disconnected: 'disconnected',
  denied: 'permission denied',
  error: 'could not open the port',
};

function tone(status: SerialStation['status']): string {
  if (status === 'connected') return '#10b981';
  if (status === 'connecting') return '#f59e0b';
  if (status === 'denied' || status === 'error') return '#ef4444';
  if (status === 'unsupported') return '#f59e0b';
  return '#8b9bb4';
}

export function SerialConnect({
  serial,
  station,
  compact = false,
}: {
  serial: SerialStation;
  station: string;
  compact?: boolean;
}) {
  const color = tone(serial.status);
  const open = serial.status === 'connected';
  const ageText =
    serial.lastLineAt === null
      ? 'no line yet'
      : `${Math.max(0, Math.round((serial.now - serial.lastLineAt) / 100) / 10)} s ago`;

  return (
    <div
      className={compact ? 'rounded-lg border border-border-subtle bg-base/40 px-3 py-2' : 'card p-5'}
      style={compact ? undefined : { borderColor: `${color}44` }}
    >
      <div className="flex items-start justify-between gap-3">
        <div className="flex items-center gap-2 min-w-0">
          <Cable size={compact ? 13 : 16} style={{ color }} />
          <span className="text-[10px] font-semibold uppercase tracking-widest text-[#5a6a82]">
            {compact ? 'usb cable' : `USB cable · ${SERIAL_BAUD_RATE} baud`}
          </span>
          <span
            className="text-[10px] font-mono px-1.5 py-0.5 rounded border shrink-0"
            style={{ color, borderColor: `${color}55` }}
          >
            {STATUS_TEXT[serial.status]}
          </span>
        </div>

        <button
          type="button"
          onClick={() => (open ? void serial.disconnect() : void serial.connect())}
          disabled={!serial.supported || serial.status === 'connecting'}
          className="shrink-0 rounded-md border px-3 py-1.5 text-xs font-semibold transition disabled:opacity-50"
          style={{ borderColor: `${color}66`, color, backgroundColor: `${color}14` }}
        >
          {open ? 'Disconnect' : serial.status === 'connecting' ? 'Connecting…' : 'Connect station'}
        </button>
      </div>

      {!serial.supported && (
        <p className="text-xs text-[#f59e0b] mt-2 flex items-start gap-1.5">
          <TriangleAlert size={13} className="mt-0.5 shrink-0" />
          <span>
            This browser cannot open a USB port. Web Serial works in Chrome or Edge on a computer, on
            this https page. Open the console there with the board plugged in.
          </span>
        </p>
      )}

      {serial.supported && (
        <>
          <p className="text-xs text-[#8b9bb4] mt-2">
            {open ? (
              <span className="flex items-center gap-1.5">
                <CircleCheck size={13} style={{ color }} className="shrink-0" />
                <span>
                  {serial.portLabel ?? 'the port you picked'} · reading {station} · last line{' '}
                  <span className="font-mono">{ageText}</span>
                </span>
              </span>
            ) : (
              <span className="flex items-center gap-1.5">
                <CircleSlash size={13} className="shrink-0" />
                <span>
                  Nothing is being read from the board.
                  {serial.knownPorts > 0
                    ? ` ${serial.knownPorts} port${serial.knownPorts === 1 ? '' : 's'} already allowed on this computer.`
                    : ' Press connect and pick the board.'}
                </span>
              </span>
            )}
          </p>

          {serial.message && (
            <p className="text-[11px] text-[#8b9bb4] mt-1.5 leading-relaxed">{serial.message}</p>
          )}

          {open && serial.stalled && (
            <p className="text-[11px] text-[#f59e0b] mt-1.5 flex items-start gap-1.5">
              <TriangleAlert size={12} className="mt-0.5 shrink-0" />
              <span>
                The port is open but the board has printed nothing for over{' '}
                {Math.round(SERIAL_STALL_MS / 1000)} s, so nothing new is reaching the platform. Check
                that the sketch is running and the baud rate is {SERIAL_BAUD_RATE}.
              </span>
            </p>
          )}

          {open && !serial.tokenReady && (
            <p className="text-[11px] text-[#f59e0b] mt-1.5 flex items-start gap-1.5">
              <TriangleAlert size={12} className="mt-0.5 shrink-0" />
              <span>
                The port is open, but the page has no station token, so the lines are read and thrown
                away: {serial.tokenError ?? 'the token lookup returned nothing'}. Sign in as the
                admin who owns the station and connect again.
              </span>
            </p>
          )}

          {open && serial.tokenReady && (
            <p className="text-[10px] text-[#5a6a82] mt-1.5 font-mono">
              sent {serial.counts.readings} readings · {serial.counts.heartbeats} heartbeats ·{' '}
              {serial.counts.detections} detections · {serial.counts.holds} holds
              {serial.counts.failures > 0 ? ` · ${serial.counts.failures} rejected` : ''}
            </p>
          )}

          <p className="text-[10px] text-[#5a6a82] mt-1.5 leading-relaxed">
            <Usb size={10} className="inline mr-1 -mt-0.5" />
            The cable is read by this tab only. Close the tab or the laptop sleeps and the stream
            stops; the sweep then goes stale and says so rather than freezing on the last angle.
          </p>
        </>
      )}
    </div>
  );
}
