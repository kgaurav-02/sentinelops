import type { Verdict } from "../types";

interface VerdictBadgeProps {
  verdict: Verdict | null;
  verdictReason: string | null;
  judgeExplanation: string | null;
}

function verdictClass(verdict: Verdict | null): string {
  if (verdict === "GO") return "verdict-go";
  if (verdict === "CONDITIONAL") return "verdict-conditional";
  if (verdict === "NO-GO") return "verdict-nogo";
  return "verdict-pending";
}

export function VerdictBadge({
  verdict,
  verdictReason,
  judgeExplanation,
}: VerdictBadgeProps) {
  return (
    <section className="card verdict-card" aria-label="Release verdict">
      <div className="verdict-row">
        <span className={`verdict-badge ${verdictClass(verdict)}`} data-testid="verdict-badge">
          {verdict ?? "PENDING"}
        </span>
        <div>
          <p className="verdict-reason" data-testid="verdict-reason">
            {verdictReason ?? "Run a scan or replay a golden run to compute a deterministic verdict."}
          </p>
          {judgeExplanation && (
            <p className="judge-explanation">
              <strong>Judge explanation:</strong> {judgeExplanation}
            </p>
          )}
        </div>
      </div>
    </section>
  );
}
