import type { RunState } from "../types";

interface BeforeAfterPanelProps {
  state: RunState | null;
}

export function BeforeAfterPanel({ state }: BeforeAfterPanelProps) {
  if (!state) {
    return (
      <section className="card" aria-label="Before and after comparison">
        <h2>Before vs After</h2>
        <p className="muted">Submit code or replay a golden run to compare evidence.</p>
      </section>
    );
  }

  const isPatchApplied = state.patch_applied ?? state.patch !== null;

  return (
    <section className="card" aria-label="Before and after comparison">
      <h2>Before vs After</h2>
      <div className="compare-grid">
        <div className="compare-col">
          <h3>Before Patch</h3>
          <p>
            <strong>Findings:</strong>{" "}
            <span data-testid="findings-before">{state.findings.length}</span>
          </p>
          <p>
            <strong>Exploit succeeded:</strong>{" "}
            <span className={state.before_result?.exploited ? "text-danger" : "text-ok"}>
              {String(state.before_result?.exploited ?? false)}
            </span>
          </p>
          <p>
            <strong>Observed indicator:</strong>{" "}
            <code>{state.before_result?.observed_indicator ?? "none"}</code>
          </p>
          <ul className="finding-list">
            {state.findings.map((f) => (
              <li key={f.finding_id}>
                <code>{f.rule_id}</code> (line {f.line}, {f.severity}): {f.message}
              </li>
            ))}
          </ul>
          <h4>Submitted Code (untrusted data)</h4>
          <pre className="code-block">
            <code>{state.input.code}</code>
          </pre>
        </div>

        <div className="compare-col">
          <h3>After Patch</h3>
          <p>
            <strong>Findings remaining:</strong>{" "}
            <span data-testid="findings-remaining">{state.after_scan.length}</span>
          </p>
          <p>
            <strong>Exploit succeeded:</strong>{" "}
            <span className={state.after_result?.exploited ? "text-danger" : "text-ok"}>
              {String(state.after_result?.exploited ?? false)}
            </span>
          </p>
          <p>
            <strong>Outcome:</strong>{" "}
            <code>{state.after_result?.outcome ?? "none"}</code>
          </p>
          <p>
            <strong>Observed indicator:</strong>{" "}
            <code>{state.after_result?.observed_indicator ?? "none"}</code>
          </p>
          <p>
            <strong>Patch source:</strong>{" "}
            <code>{isPatchApplied && state.patch ? state.patch.source : "none"}</code>
          </p>
          {isPatchApplied && state.patch && <p className="muted">{state.patch.rationale}</p>}
          <h4>Unified Patch Diff</h4>
          <pre className="code-block diff-block">
            <code>
              {isPatchApplied && state.patch ? state.patch.diff : "No patch applied."}
            </code>
          </pre>
        </div>
      </div>
    </section>
  );
}
