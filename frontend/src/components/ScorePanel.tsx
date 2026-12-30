import type { RunState } from "../types";
import { formatScoreArithmetic } from "../utils/score";

interface ScorePanelProps {
  state: RunState | null;
}

export function ScorePanel({ state }: ScorePanelProps) {
  const beforeDeductions = state?.score_breakdown?.before_deductions ?? [];
  const afterDeductions = state?.score_breakdown?.after_deductions ?? [];

  return (
    <section className="card" aria-label="Security score breakdown">
      <h2>Score &amp; Deduction Breakdown</h2>
      {!state ? (
        <p className="muted">Scores appear once a run completes.</p>
      ) : (
        <>
          <div className="score-grid">
            <div className="score-box">
              <span className="score-label">Before Patch</span>
              <span className="score-value" data-testid="score-before">
                {state.score_before ?? "—"}
              </span>
              <code className="score-math" data-testid="math-before">
                {formatScoreArithmetic(beforeDeductions, state.score_before)}
              </code>
            </div>
            <div className="score-box">
              <span className="score-label">After Patch</span>
              <span className="score-value score-after" data-testid="score-after">
                {state.score_after ?? "—"}
              </span>
              <code className="score-math" data-testid="math-after">
                {formatScoreArithmetic(afterDeductions, state.score_after)}
              </code>
            </div>
          </div>

          {beforeDeductions.length > 0 && (
            <table className="deduction-table">
              <thead>
                <tr>
                  <th>Rule</th>
                  <th>Points</th>
                  <th>Reason</th>
                  <th>Evidence</th>
                </tr>
              </thead>
              <tbody>
                {beforeDeductions.map((d, idx) => (
                  <tr key={`${d.finding_id}-${d.rule_id}-${idx}`}>
                    <td>
                      <code>{d.rule_id}</code>
                    </td>
                    <td>-{d.points}</td>
                    <td>{d.reason}</td>
                    <td>
                      <code>{d.evidence}</code>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </>
      )}
    </section>
  );
}
