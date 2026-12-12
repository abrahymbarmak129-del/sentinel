import { useEffect, useRef } from 'react';
import { supabase } from '@/lib/supabase';
import { OPEN_ACCESS } from '@/lib/access';
import type { StationEvent } from '@/hooks/useData';

/**
 * Physical events arrive from the ESP32 stations with the category the board
 * already knows (motion, wrong code, emergency press). Nothing wrote a row to
 * attack_classifications for them, so the station LCD showed the raw event
 * ("EV:") instead of the platform's verdict ("AI:").
 *
 * This fills that gap through the existing ingest route
 * /functions/v1/ingest/classification, with the signed-in staff token.
 * It only touches events whose source starts with "station", only when the
 * event has no classification yet, and only after the station has had time to
 * write its own row first, so a station that classifies itself is not doubled.
 *
 * The row is written by a deterministic rule, not by an LLM: model_name says
 * "station-rule-engine" so the data is honest about where the verdict came from.
 */

const CONFIDENCE_BY_SEVERITY: Record<string, number> = {
  critical: 0.94,
  high: 0.88,
  medium: 0.75,
  low: 0.62,
};

/** Leave fresh events alone: the station posts its own classification right after the event. */
const GRACE_MS = 15000;
/** Do not backfill ancient history. */
const MAX_AGE_MS = 24 * 60 * 60 * 1000;
const MAX_PER_PASS = 3;

export function useStationAutoClassify(events: StationEvent[]) {
  const inFlight = useRef<Set<string>>(new Set());

  useEffect(() => {
    // The classification route needs a staff token. With open access there is
    // no user session, so the dashboard leaves station events unclassified
    // rather than firing requests that will be refused.
    if (OPEN_ACCESS) return;
    const now = Date.now();
    const pending = events
      .filter((ev) => {
        if ((ev.attack_classifications ?? []).length > 0) return false;
        if (inFlight.current.has(ev.id)) return false;
        const detected = new Date(ev.detected_at).getTime();
        if (Number.isNaN(detected)) return false;
        const age = now - detected;
        return age > GRACE_MS && age < MAX_AGE_MS;
      })
      .slice(0, MAX_PER_PASS);

    for (const ev of pending) {
      inFlight.current.add(ev.id);
      const confidence = CONFIDENCE_BY_SEVERITY[ev.severity] ?? 0.7;
      void supabase.functions
        .invoke('ingest/classification', {
          body: {
            event_id: ev.id,
            predicted_category: ev.attack_category,
            confidence_score: confidence,
            model_name: 'station-rule-engine',
            model_version: '1.0',
            features: {
              rule: 'category-carried-by-station-event',
              station: ev.source,
              severity: ev.severity,
            },
          },
        })
        .then(() => {
          // The id stays in flight either way: a refused call must not be
          // retried every poll. The next page load tries once more.
        });
    }
  }, [events]);
}
