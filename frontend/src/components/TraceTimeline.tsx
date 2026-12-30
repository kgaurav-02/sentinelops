import type { TraceEvent } from "../types";
import { getTraceStatusMeta } from "../utils/status";

interface TraceTimelineProps {
  events: TraceEvent[];
  totalCount: number;
  isReplaying: boolean;
}

export function TraceTimeline({ events, totalCount, isReplaying }: TraceTimelineProps) {
  return (
    <section className="card" aria-label="Agent trace timeline">
      <div className="card-header">
        <h2>Trace Timeline</h2>
        <span className="muted">
          {events.length} / {totalCount} events{isReplaying ? " (replaying...)" : ""}
        </span>
      </div>
      {events.length === 0 ? (
        <p className="muted">No trace events yet.</p>
      ) : (
        <ol className="timeline">
          {events.map((event) => {
            const meta = getTraceStatusMeta(event.status);
            return (
              <li key={event.id} className={`timeline-item ${meta.className}`}>
                <div className="timeline-top">
                  <span className="timeline-agent">
                    {event.agent} / <strong>{event.step}</strong>
                  </span>
                  <span className="timeline-badges">
                    <span className={`status-pill ${meta.className}`} title={meta.description}>
                      {meta.label}
                    </span>
                    <span className="duration">{event.duration_ms.toFixed(2)} ms</span>
                  </span>
                </div>
                {meta.isFallback && (
                  <p className="fallback-note">
                    Template fallback — deterministic template used (not live LLM output).
                  </p>
                )}
                {event.error && <p className="timeline-error">{event.error}</p>}
                {event.tool_calls.length > 0 && (
                  <ul className="tool-calls">
                    {event.tool_calls.map((tc, idx) => (
                      <li key={`${event.id}-${idx}`}>
                        <code>{tc.name}</code>
                        {tc.output_summary ? ` — ${tc.output_summary}` : ""}
                        {tc.error ? ` (error: ${tc.error})` : ""}
                      </li>
                    ))}
                  </ul>
                )}
              </li>
            );
          })}
        </ol>
      )}
    </section>
  );
}
