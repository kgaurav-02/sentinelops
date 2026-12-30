# 2–3 Minute Demo Walkthrough Script

**Goal:** Show how SentinelOps proves vulnerabilities deterministically in an isolated Docker sandbox, applies a minimal scoped patch, re-verifies, and produces an immutable verdict — even completely offline via Replay.

| Timestamp | On Screen | Narration |
|---|---|---|
| **0:00 – 0:25** | Open SentinelOps UI (`http://localhost:5173`). Show top header & Replay controls. | "AI code reviewers guess whether a flaw is exploitable. SentinelOps proves it inside a hardened Docker sandbox and computes release verdicts strictly from deterministic evidence." |
| **0:25 – 0:50** | Select `command_injection.json` in **Offline Replay**, set speed `4x`, click **Replay Offline**. | "This replay uses saved golden-run JSON with zero API or Docker calls. Watch the trace timeline emit every agent step — scanner, Red Team, sandbox, Blue Team, re-scan, re-exploit, scoring, verdict, and Judge." |
| **0:50 – 1:15** | Pause on a yellow **Template Fallback** event in the Trace Timeline. | "Notice we're completely transparent: when live LLM isn't enabled, every fallback event is labeled **Template Fallback** — never disguised as live model output." |
| **1:15 – 1:50** | Scroll to **Before vs After** panel. Highlight `Exploit succeeded: true` (`SENTINELOPS_CMD_PWNED`) on the left, then the unified diff on the right (`shell=False` + arg list), then `Exploit succeeded: false` and `Findings remaining: 0`. | "Before patching, the Red Team payload executed inside a non-root, `--network none`, read-only Docker container and leaked the marker `SENTINELOPS_CMD_PWNED`. Blue Team patched only the target function with a minimal unified diff, and the exact same exploit failed on re-execution." |
| **1:50 – 2:15** | Scroll to **Score & Deduction Breakdown** panel. Point to `100 - 40 - 20 - 25 - 20 = -5 (clamped at 0)` → `100 - 0 = 100`. | "Every point deduction cites the exact rule ID, severity penalty, and observed sandbox evidence. Score jumped from `0` to `100`." |
| **2:15 – 2:40** | Scroll up to the green **GO** Verdict Badge and `verdict_reason`. | "The verdict comes strictly from deterministic rules — never LLM opinion. The Judge explains it, and if an LLM ever contradicts the verdict, SentinelOps flags a warning and keeps the deterministic result. Ready to ship!" |
| **2:40 – 3:00** *(optional)* | Switch dropdown to `sql_injection.json` or `path_traversal.json` and click **Replay Offline**. | "The same pipeline handles SQL injection and path traversal end-to-end — reproducible, auditable, and safe." |
