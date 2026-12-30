import type { PresetItem, RunState } from "./types";

const API_BASE = (import.meta.env.VITE_API_BASE_URL || "http://127.0.0.1:8000").replace(
  /\/+$/,
  ""
);

export async function fetchPresets(): Promise<PresetItem[]> {
  const res = await fetch(`${API_BASE}/presets`);
  if (!res.ok) {
    throw new Error(`Failed to fetch presets (${res.status})`);
  }
  const data = (await res.json()) as { presets: PresetItem[] };
  return data.presets;
}

export async function createRun(payload: {
  preset?: string;
  code?: string;
  filename?: string;
}): Promise<RunState> {
  const res = await fetch(`${API_BASE}/runs`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  if (!res.ok) {
    const detail = await res.text();
    throw new Error(`Run failed (${res.status}): ${detail}`);
  }
  const data = (await res.json()) as { run_id: string; state: RunState };
  return data.state;
}
