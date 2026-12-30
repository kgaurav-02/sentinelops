import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import App from "../App";
import { BeforeAfterPanel } from "../components/BeforeAfterPanel";
import { VerdictBadge } from "../components/VerdictBadge";
import { GOLDEN_RUNS } from "../replay";
import { formatScoreArithmetic } from "../utils/score";
import { getTraceStatusMeta } from "../utils/status";

afterEach(() => {
  vi.restoreAllMocks();
});

describe("timeline status mapping", () => {
  it("maps ok, fallback, warning, and error clearly", () => {
    expect(getTraceStatusMeta("ok").className).toBe("status-ok");
    expect(getTraceStatusMeta("fallback").isFallback).toBe(true);
    expect(getTraceStatusMeta("fallback").label).toMatch(/Template Fallback/i);
    expect(getTraceStatusMeta("warning").className).toBe("status-warning");
    expect(getTraceStatusMeta("error").className).toBe("status-error");
  });
});

describe("score arithmetic display", () => {
  it("shows exact deduction math and clamping", () => {
    expect(formatScoreArithmetic([], 100)).toBe("100 - 0 = 100");
    expect(
      formatScoreArithmetic(
        [
          { finding_id: "1", rule_id: "CMD-001", points: 40, reason: "crit", evidence: "x" },
          { finding_id: "1", rule_id: "CMD-001", points: 20, reason: "exp", evidence: "y" },
          { finding_id: "2", rule_id: "CMD-002", points: 25, reason: "high", evidence: "z" },
          { finding_id: "2", rule_id: "CMD-002", points: 20, reason: "exp", evidence: "w" },
        ],
        0
      )
    ).toBe("100 - 40 - 20 - 25 - 20 = -5 (clamped at 0)");
  });
});

describe("VerdictBadge", () => {
  it.each([
    ["GO", "Clean re-scan"],
    ["CONDITIONAL", "Findings remain"],
    ["NO-GO", "Exploit still succeeds"],
  ] as const)("renders %s and exact reason without recomputing", (verdict, reason) => {
    render(<VerdictBadge verdict={verdict} verdictReason={reason} judgeExplanation="Summary" />);
    expect(screen.getByTestId("verdict-badge")).toHaveTextContent(verdict);
    expect(screen.getByTestId("verdict-reason")).toHaveTextContent(reason);
  });
});

describe("Offline Replay", () => {
  it("replays bundled golden run without making any fetch calls", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    render(<App />);
    fireEvent.click(screen.getByRole("button", { name: /Replay Offline/i }));

    expect(screen.getByTestId("mode-badge")).toHaveTextContent(/Offline Replay/i);
    expect(screen.getByTestId("verdict-badge")).toHaveTextContent(
      GOLDEN_RUNS.command_injection.verdict ?? ""
    );
    await waitFor(
      () => {
        expect(screen.getAllByText(/Template Fallback/i).length).toBeGreaterThan(0);
      },
      { timeout: 3000 }
    );
    expect(fetchSpy).not.toHaveBeenCalled();
  });
});

describe("BeforeAfterPanel", () => {
  it("displays findings_remaining from after_scan rather than before_scan", () => {
    const state = GOLDEN_RUNS.command_injection;
    render(<BeforeAfterPanel state={state} />);
    expect(screen.getByTestId("findings-before")).toHaveTextContent(
      String(state.findings.length)
    );
    expect(screen.getByTestId("findings-remaining")).toHaveTextContent(
      String(state.after_scan.length)
    );
  });
});
