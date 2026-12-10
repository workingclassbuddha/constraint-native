import type { ActionKind, ConstraintSnapshot, GateDecision, RunResponse, TraceEvent } from "./runtimeTypes";

const startedAt = new Date("2026-04-22T02:00:00.000Z").toISOString();

function snapshot(
  lambda: number,
  gamma: number,
  theta: number,
  mirror: number,
  breathingState: ConstraintSnapshot["breathingState"],
  warnings: string[] = [],
): ConstraintSnapshot {
  return {
    lambda,
    gamma,
    theta,
    mirror,
    mirrorVariance: warnings.includes("mirror_variance_spike") ? 0.016 : 0.006,
    breathingState,
    scar: warnings.includes("scar_rising") ? 0.18 : 0.04,
    recoveryLatency: warnings.includes("recovery_latency_spike") ? 3 : 0,
    autocorrelation: warnings.includes("critical_slowing") ? 0.76 : 0.18,
    warnings,
  };
}

function event(
  step: number,
  kind: ActionKind,
  decision: GateDecision,
  text: string,
  constraints: ConstraintSnapshot,
  changedFiles: string[] = [],
  ok = true,
): TraceEvent {
  return {
    step,
    proposal: {
      kind,
      intent: text,
      target: kind === "test" ? "pytest" : kind === "patch" ? "calculator.py" : "repository",
      params: {},
      expectedGain: kind === "patch" ? 0.2 : 0.1,
      expectedCost: kind === "patch" || kind === "test" ? 0.12 : 0.03,
      riskTags: kind === "patch" ? ["write", "source_change"] : kind === "test" ? ["verification"] : [],
      requiresApproval: false,
    },
    decision: {
      decision,
      reason: decision === "ALLOW" ? "projected state remains viable" : "gate redirected the loop into recovery",
      constraintsBefore: constraints,
      projectedConstraints: constraints,
      recoveryAction: decision === "RECOVER" ? "withdraw" : null,
    },
    observation: {
      tool: kind === "patch" ? "apply_patch" : kind === "test" ? "run_shell" : kind === "finish" ? "artifact_write" : "repo_search",
      ok,
      status: decision === "ALLOW" ? "executed" : "skipped",
      output: ok ? "completed" : "failed verification",
      error: ok ? null : "command failed",
      exitCode: ok ? 0 : 4,
      changedFiles,
      citations: [],
      artifact: kind === "finish" ? ".cna/artifacts/sample_run_offline/run-summary.md" : null,
      patchSet: kind === "patch" ? {
        filesChanged: changedFiles,
        insertions: 1,
        deletions: 1,
        validationStatus: "applied",
        requiresApproval: false,
        reason: null,
      } : null,
    },
    constraints,
    citations: [],
    changedFiles,
    text,
    timestamp: new Date(Date.parse(startedAt) + step * 1500).toISOString(),
  };
}

export function createSampleRun(task: string, cwd: string): RunResponse {
  const constraints = [
    snapshot(0.79, 0.73, 0.68, 0.34, "BREATHING"),
    snapshot(0.78, 0.82, 0.64, 0.36, "BREATHING"),
    snapshot(0.72, 0.86, 0.5, 0.29, "BREATHING"),
    snapshot(0.66, 0.8, 0.36, 0.18, "CHAOTIC", ["mirror_variance_spike"]),
    snapshot(0.71, 0.84, 0.46, 0.25, "BREATHING"),
    snapshot(0.77, 0.88, 0.38, 0.25, "BREATHING"),
    snapshot(0.76, 0.91, 0.36, 0.24, "BREATHING"),
  ];
  const trace = [
    event(1, "orient", "ALLOW", "Located source and test evidence before acting.", constraints[0]),
    event(2, "bind", "ALLOW", "Bound the plan to calculator.py and tests/test_calculator.py.", constraints[1]),
    event(3, "patch", "ALLOW", "Replaced incorrect subtraction with addition.", constraints[2], ["calculator.py"]),
    event(4, "test", "ALLOW", "A verification command failed and raised variance.", constraints[3], [], false),
    event(5, "withdraw", "ALLOW", "Withdrew from high-cost work to recover mirror health.", constraints[4]),
    event(6, "test", "ALLOW", "Verification passed after recovery.", constraints[5]),
    event(7, "finish", "ALLOW", "Wrote the auditable run summary artifact.", constraints[6], [
      ".cna/artifacts/sample_run_offline/run-summary.md",
    ]),
  ];

  return {
    run: {
      runId: "sample_run_offline",
      task,
      cwd,
      status: "COMPLETED",
      budget: { maxSteps: 18, remainingSteps: 11, maxSeconds: 90 },
      startedAt,
      completedAt: trace[trace.length - 1].timestamp,
      objective: `Complete the task while preserving viability: ${task}`,
      currentStep: trace.length,
      artifacts: [".cna/artifacts/sample_run_offline/run-summary.md"],
      providerConfig: { provider: "mock", model: null, temperature: 0.2, maxTokens: 1200, live: false },
      workspaceRef: {
        sourceCwd: cwd,
        worktreePath: `${cwd}/.cna/worktrees/sample_run_offline`,
        branch: "codex/cna-run-sample_run_offline",
        baseCommit: "sample",
        dirtyStateNote: null,
        isolated: true,
      },
    },
    trace,
    constraints: constraints[constraints.length - 1],
    events: [],
  };
}
