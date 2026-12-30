# Architecture

> Placeholder document — to be expanded as implementation phases progress.

## Pipeline Overview

1. **Static Scanner** — inspects untrusted source code as data and records initial findings on `RunState`.
2. **Red Team Attacker** — proposes exploit payloads executed strictly inside the Docker sandbox.
3. **Blue Team Defender** — proposes remediation patches and triggers re-scan and re-exploitation checks.
4. **Verifier / Judge** — emits the release verdict (`GO` / `CONDITIONAL` / `NO-GO`) from deterministic evidence (exploit run results and re-scan results). The LLM explains the verdict only.

Every agent step emits a structured trace event containing start time, end time, tool calls, and errors.
