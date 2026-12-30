import commandInjection from "./golden_runs/command_injection.json";
import pathTraversal from "./golden_runs/path_traversal.json";
import sqlInjection from "./golden_runs/sql_injection.json";
import type { RunState } from "./types";

export const GOLDEN_RUNS: Record<string, RunState> = {
  command_injection: commandInjection as RunState,
  sql_injection: sqlInjection as RunState,
  path_traversal: pathTraversal as RunState,
};

export const GOLDEN_RUN_NAMES = Object.keys(GOLDEN_RUNS);
