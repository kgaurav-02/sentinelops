# SentinelOps

SentinelOps is an adversarial multi-agent code security and release-readiness system for Python code. Unlike LLM-only code reviewers that guess whether a vulnerability matters, SentinelOps runs a Static Scanner, Red Team Attacker, Blue Team Defender, and Judge sequentially over a typed `RunState`, executes exploits strictly inside a hardened Docker sandbox before and after patching, and computes `GO` / `CONDITIONAL` / `NO-GO` verdicts solely from deterministic evidence.

> **Live Demo URL:** _Not deployed yet — see [docs/deploy.md](docs/deploy.md)._

## Architecture

```mermaid
flowchart LR
    UI["Frontend (React + Vite + TS)"] -->|"POST /runs"| API["FastAPI API"]
    UI -.->|"Offline Replay (no network)"| GR["Bundled Golden Runs"]
    API --> ORC["PipelineOrchestrator"]
    ORC --> S1["StaticScanner (AST + regex)"]
    S1 --> RT["RedTeamAgent (LLM / template)"]
    RT --> SB1["DockerSandboxRunner (before)"]
    SB1 --> BT["BlueTeamAgent (diff + scope guard)"]
    BT --> S2["StaticScanner (re-scan)"]
    S2 --> SB2["DockerSandboxRunner (after)"]
    SB2 --> SC["Deterministic Scoring"]
    SC --> VR["Deterministic Verdict"]
    VR --> JG["JudgeAgent (explanation only)"]
    JG --> AL["Audit Log (docs/runs/)"]
```

## Pipeline Steps & `RunState` Summary

1. **Static Scanner** (`scanner.py`, `rules/`): 6 deterministic rules across 5 vulnerability classes (`CMD-001`, `CMD-002`, `SQL-001`, `PATH-001`, `EXEC-001`, `SECRET-001`).
2. **Red Team** (`red_team.py`): generates up to 3 `ExploitAttempt` payloads (capped per run).
3. **Docker Sandbox (before)** (`runner.py`, `harness.py`): runs fixed non-LLM harness in `python:3.11-slim` (`--network none`, `--read-only`, `--tmpfs`, `--memory 256m`, `--cpus 0.5`, `--pids-limit 64`, `--user 10001`, `--cap-drop ALL`, `no-new-privileges`, `--pull never`, hard timeout `SANDBOX_TIMEOUT_SECONDS=15`).
4. **Blue Team** (`blue_team.py`, `diff_utils.py`): proposes a minimal unified diff `Patch`, applies it to a copy of the code, and rejects any patch that fails to apply or touches lines outside the target function.
5. **Re-verification**: re-scans patched code (`after_scan`) and re-runs the exploit in Docker (`after_result`).
6. **Scoring** (`scoring.py`): starts at `100`, deducts by severity (`critical: 40`, `high: 25`, `medium: 10`, `low: 5`) plus `20` per exploited finding, clamped at `0`, with itemized `ScoreBreakdown`.
7. **Verdict** (`verdict.py`): `NO-GO` if exploit succeeds after patch or `score_after < 60`; `GO` if no exploit after patch, clean re-scan, and `score_after >= 85`; otherwise `CONDITIONAL`.
8. **Judge** (`judge.py`): explains the verdict in plain English without ever altering it; logs a `warning` trace event if the explanation contradicts the verdict.
9. **Audit Log** (`audit_log.py`): persists full `RunState` JSON to gitignored `docs/runs/`.

`RunState` fields: `run_id`, `input`, `findings`, `exploit_attempts`, `patch`, `after_scan`, `before_result`, `after_result`, `score_before`, `score_after`, `score_breakdown`, `verdict`, `verdict_reason`, `judge_explanation`, `trace`, `errors`.

## Model & Tool Integration

| Component | LLM Used? | Fallback / Deterministic Tool |
|---|---|---|
| Static Scanner | No | Python AST rules (regex fallback on `SyntaxError`) |
| Red Team | Optional (`ENABLE_LIVE_LLM`) | Deterministic exploit template per class |
| Sandbox Runner | No | Fixed `harness.py` in hardened Docker container |
| Blue Team | Optional (`ENABLE_LIVE_LLM`) | Deterministic unified-diff template + AST scope check |
| Scoring & Verdict | No | Pure deterministic arithmetic and rule checks |
| Judge | Optional (`ENABLE_LIVE_LLM`) | Deterministic evidence summary + contradiction check |

> **Honest note on golden runs:** All shipped golden runs in `docs/golden_run/` (`command_injection.json`, `sql_injection.json`, `path_traversal.json`) were produced with deterministic **templates** (`ENABLE_LIVE_LLM=false`), not live LLM output. The UI explicitly labels every `fallback` trace event as **Template Fallback**.

## Edge Cases & Fallbacks

- **LLM invalid JSON / parse failure**: strict Pydantic validation with 1 retry, then deterministic template fallback logged with `status="fallback"` and reason.
- **Rate limits / `$0` balance / missing API key**: caught immediately and routed to template fallback with `status="fallback"`.
- **Patch rejection (bad diff or out-of-scope edits)**: logged in `trace` (`status="error"`) and `errors[]`; pipeline continues safely with no patch applied.
- **Sandbox timeout**: host-side `docker kill` + `docker rm -f` + temp directory removal in `try/finally`. Default timeout is `15s` to tolerate Docker Desktop cold-start spikes.
- **Prompt injection**: code under review is treated as untrusted **DATA** wrapped in `<<<UNTRUSTED_CODE_DATA>>>` blocks; verdicts come solely from deterministic evidence.

## Clean-Clone Setup

### 1. Environment
```powershell
git clone <repo-url> sentinelops
cd sentinelops
Copy-Item .env.example .env
```

#### Optional: Enable Google Gemini (Live LLM)
1. Get an API key from **Google AI Studio** (`https://aistudio.google.com/apikey`).
2. Add these values to your local `.env` (never commit `.env` or paste real keys into source control):
   ```dotenv
   LLM_PROVIDER=gemini
   GEMINI_API_KEY=<your-gemini-key>
   GEMINI_MODEL=gemini-3.5-flash-lite
   ```
3. To keep offline/deterministic templates only, leave `LLM_PROVIDER=none` (default).
4. **Pricing note:** Free-tier limits and quotas change frequently — check Google's current Gemini API pricing page before running heavy workloads.

### 2. Backend & Sandbox Image
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
docker build -f Dockerfile.sandbox -t sentinelops-sandbox:latest .
```

### 3. Backend Tests
```powershell
# Docker Desktop running (runs all unit + real Docker sandbox tests)
.\.venv\Scripts\python.exe -m pytest -v -rs
```

### 4. Start API Server
```powershell
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
# Optional: pass --env-file ../.env to load Anthropic credentials for live LLM
```

### 5. Frontend & Tests
```powershell
cd ..\frontend
npm install
npm test
npm run build
npm run dev
```

Open `http://localhost:5173`. Click **Replay Offline** to demo with zero backend/Docker dependency, or **Run Live Analysis** when the API and Docker are running.
