import type { TraceStatus } from "../types";

export interface TraceStatusMeta {
  label: string;
  className: string;
  isFallback: boolean;
  description: string;
}

const STATUS_MAP: Record<TraceStatus, TraceStatusMeta> = {
  ok: {
    label: "OK",
    className: "status-ok",
    isFallback: false,
    description: "Completed normally",
  },
  fallback: {
    label: "Template Fallback",
    className: "status-fallback",
    isFallback: true,
    description: "Deterministic template used instead of live LLM output",
  },
  warning: {
    label: "Warning",
    className: "status-warning",
    isFallback: false,
    description: "Explanation flagged for review; deterministic verdict unchanged",
  },
  error: {
    label: "Error",
    className: "status-error",
    isFallback: false,
    description: "Step failed or patch was rejected",
  },
};

export function getTraceStatusMeta(status: TraceStatus): TraceStatusMeta {
  return STATUS_MAP[status];
}
