import { useState } from "react";
import { createRun } from "./api";
import { BeforeAfterPanel } from "./components/BeforeAfterPanel";
import { ScorePanel } from "./components/ScorePanel";
import { TraceTimeline } from "./components/TraceTimeline";
import { VerdictBadge } from "./components/VerdictBadge";
import { GOLDEN_RUNS, GOLDEN_RUN_NAMES } from "./replay";
import type { RunState } from "./types";

const SPEEDS = [0.5, 1, 2, 4, 10];

export function App() {
  const [selectedPreset, setSelectedPreset] = useState("command_injection");
  const [customCode, setCustomCode] = useState("");
  const [replayName, setReplayName] = useState("command_injection");
  const [speed, setSpeed] = useState(4);
  const [runState, setRunState] = useState<RunState | null>(null);
  const [visibleCount, setVisibleCount] = useState(0);
  const [isReplaying, setIsReplaying] = useState(false);
  const [isRunning, setIsRunning] = useState(false);
  const [modeLabel, setModeLabel] = useState<"idle" | "live" | "replay">("idle");
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  async function handleLiveRun() {
    setErrorMsg(null);
    setIsReplaying(false);
    setIsRunning(true);
    setModeLabel("live");
    try {
      const payload =
        customCode.trim().length > 0
          ? { code: customCode, filename: "submission.py" }
          : { preset: selectedPreset };
      const state = await createRun(payload);
      setRunState(state);
      setVisibleCount(state.trace.length);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setIsRunning(false);
    }
  }

  function handleReplayOffline() {
    const golden = GOLDEN_RUNS[replayName];
    if (!golden) return;
    setErrorMsg(null);
    setModeLabel("replay");
    setRunState(golden);
    setVisibleCount(0);
    setIsReplaying(true);

    let idx = 0;
    const stepNext = () => {
      if (idx >= golden.trace.length) {
        setIsReplaying(false);
        return;
      }
      const event = golden.trace[idx];
      idx += 1;
      const delay = Math.min(Math.max(event.duration_ms / speed, 60), 1200);
      window.setTimeout(() => {
        setVisibleCount(idx);
        stepNext();
      }, delay);
    };
    stepNext();
  }

  const visibleEvents = runState ? runState.trace.slice(0, visibleCount) : [];

  return (
    <main className="container">
      <header className="hero">
        <div>
          <h1>SentinelOps</h1>
          <p className="subtitle">
            Adversarial multi-agent code security &amp; deterministic release-readiness arena
          </p>
        </div>
        <span className="mode-badge" data-testid="mode-badge">
          Mode: {modeLabel === "replay" ? "Offline Replay (no API/Docker)" : modeLabel}
        </span>
      </header>

      <section className="card controls-card" aria-label="Run and replay controls">
        <div className="controls-grid">
          <div>
            <h2>Live Run (requires API + Docker)</h2>
            <label htmlFor="preset-select">Preset sample</label>
            <select
              id="preset-select"
              value={selectedPreset}
              onChange={(e) => setSelectedPreset(e.target.value)}
            >
              <option value="command_injection">command_injection.py</option>
              <option value="sql_injection">sql_injection.py</option>
              <option value="path_traversal">path_traversal.py</option>
            </select>
            <label htmlFor="custom-code">Or paste Python code (overrides preset)</label>
            <textarea
              id="custom-code"
              rows={4}
              value={customCode}
              onChange={(e) => setCustomCode(e.target.value)}
              placeholder="def handler(user_input): ..."
            />
            <button type="button" onClick={handleLiveRun} disabled={isRunning}>
              {isRunning ? "Running Pipeline..." : "Run Live Analysis"}
            </button>
          </div>

          <div>
            <h2>Offline Replay (golden runs, zero network)</h2>
            <label htmlFor="replay-select">Saved golden run</label>
            <select
              id="replay-select"
              value={replayName}
              onChange={(e) => setReplayName(e.target.value)}
            >
              {GOLDEN_RUN_NAMES.map((name) => (
                <option key={name} value={name}>
                  {name}.json (verdict: {GOLDEN_RUNS[name].verdict})
                </option>
              ))}
            </select>
            <label htmlFor="speed-select">Playback speed</label>
            <select
              id="speed-select"
              value={speed}
              onChange={(e) => setSpeed(Number(e.target.value))}
            >
              {SPEEDS.map((s) => (
                <option key={s} value={s}>
                  {s}x
                </option>
              ))}
            </select>
            <button
              type="button"
              className="secondary-btn"
              onClick={handleReplayOffline}
            >
              Replay Offline
            </button>
            <p className="muted replay-note">
              Bundled golden runs were produced with deterministic templates (not live LLM output).
            </p>
          </div>
        </div>
        {errorMsg && <p className="error-banner">{errorMsg}</p>}
      </section>

      <VerdictBadge
        verdict={runState?.verdict ?? null}
        verdictReason={runState?.verdict_reason ?? null}
        judgeExplanation={runState?.judge_explanation ?? null}
      />

      <div className="two-col">
        <TraceTimeline
          events={visibleEvents}
          totalCount={runState?.trace.length ?? 0}
          isReplaying={isReplaying}
        />
        <ScorePanel state={runState} />
      </div>

      <BeforeAfterPanel state={runState} />
    </main>
  );
}
export default App;
