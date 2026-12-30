import type { ScoreDeduction } from "../types";

export function formatScoreArithmetic(
  deductions: ScoreDeduction[],
  finalScore: number | null
): string {
  if (deductions.length === 0) {
    const shown = finalScore ?? 100;
    return `100 - 0 = ${shown}`;
  }
  const rawTotal = 100 - deductions.reduce((sum, item) => sum + item.points, 0);
  const terms = deductions.map((d) => String(d.points)).join(" - ");
  const shown = finalScore ?? Math.max(0, rawTotal);
  if (rawTotal < 0) {
    return `100 - ${terms} = ${rawTotal} (clamped at ${shown})`;
  }
  return `100 - ${terms} = ${shown}`;
}
