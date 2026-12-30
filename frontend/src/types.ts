export type TraceStatus = "ok" | "error" | "fallback" | "warning";
export type Verdict = "GO" | "CONDITIONAL" | "NO-GO";
export type SourceKind = "llm" | "template";

export interface ToolCallRecord {
  name: string;
  arguments: Record<string, unknown>;
  output_summary: string | null;
  error: string | null;
}

export interface TraceEvent {
  id: string;
  agent: string;
  step: string;
  started_at: string;
  ended_at: string;
  duration_ms: number;
  tool_calls: ToolCallRecord[];
  status: TraceStatus;
  error: string | null;
}

export interface RunInput {
  source_type: "inline" | "preset";
  code: string;
  filename: string;
  preset_name: string | null;
}

export interface Finding {
  finding_id: string;
  rule_id: string;
  vuln_class: string;
  severity: "low" | "medium" | "high" | "critical";
  cwe: string;
  line: number;
  snippet: string;
  message: string;
  evidence: string;
}

export interface ExploitAttempt {
  attempt_id: string;
  finding_id: string;
  vuln_class: string;
  target_function: string;
  payload: string;
  success_indicator: string;
  rationale: string;
  source: SourceKind;
}

export interface SandboxResult {
  exploited: boolean;
  outcome?: "exploited" | "not_exploited" | "error" | "not_applied";
  observed_indicator: string | null;
  stdout: string;
  stderr: string;
  exit_code: number | null;
  duration_ms: number;
  timed_out: boolean;
  docker_command: string[];
}

export interface Patch {
  patch_id: string;
  finding_id: string;
  diff: string;
  source: SourceKind;
  rationale: string;
}

export interface ScoreDeduction {
  finding_id: string;
  rule_id: string;
  points: number;
  reason: string;
  evidence: string;
}

export interface ScoreBreakdown {
  before_deductions: ScoreDeduction[];
  after_deductions: ScoreDeduction[];
}

export interface RunState {
  run_id: string;
  input: RunInput;
  findings: Finding[];
  exploit_attempts: ExploitAttempt[];
  patch: Patch | null;
  patch_applied?: boolean;
  after_scan: Finding[];
  before_result: SandboxResult | null;
  after_result: SandboxResult | null;
  score_before: number | null;
  score_after: number | null;
  score_breakdown: ScoreBreakdown;
  verdict: Verdict | null;
  verdict_reason: string | null;
  judge_explanation: string | null;
  trace: TraceEvent[];
  errors: string[];
}

export interface PresetItem {
  name: string;
  filename: string;
  code: string;
}
