import { FormEvent, useEffect, useMemo, useRef, useState } from "react";
import {
  cancelRuntimeRun,
  fetchEvolutionProposals,
  fetchExecutionPath,
  fetchMemoryRecords,
  fetchPluginRegistry,
  fetchRuntimeDiff,
  fetchRuntimeRun,
  fetchTrustStatus,
  grantPlugin,
  installPlugin,
  runPluginTool,
  resolveRuntimeApproval,
  resumeRuntimeRun,
  runDeterministicGauntlet,
  startRuntimeRun,
  streamRuntimeEvents,
  enablePlugin,
  disablePlugin,
} from "../agent/runtimeClient";
import type { RuntimeEventSubscription } from "../agent/runtimeClient";
import type {
  ApprovalRequest,
  BrokerToolResult,
  CapabilityGrant,
  ConstraintSnapshot,
  EvolutionProposal,
  ExecutionPath,
  GauntletRun,
  MemoryRecord,
  PluginManifest,
  PluginRiskReport,
  ProviderName,
  RunEvent,
  RunResponse,
  TrustStatus,
  TraceEvent,
} from "../agent/runtimeTypes";
import { Gauge } from "../components/Gauge";

const defaultTask = "Fix the calculator bug and recover from one induced verification failure.";
const defaultCwd = "services/runtime/tests/fixtures/buggy_repo";
const terminalStatuses = new Set(["COMPLETED", "FAILED", "BLOCKED", "CANCELED"]);

function formatPercent(value: number) {
  return `${Math.round(value * 100)}%`;
}

function currentConstraints(response: RunResponse | null, trace: TraceEvent[]): ConstraintSnapshot | null {
  if (trace.length > 0) return trace[trace.length - 1].constraints;
  return response?.constraints ?? null;
}

function mergeEvent(events: RunEvent[], next: RunEvent) {
  if (events.some((event) => event.sequence === next.sequence)) return events;
  return [...events, next].sort((a, b) => a.sequence - b.sequence).slice(-240);
}

export function AgentPage() {
  const [task, setTask] = useState(defaultTask);
  const [cwd, setCwd] = useState(defaultCwd);
  const [maxSteps, setMaxSteps] = useState(18);
  const [provider, setProvider] = useState<ProviderName>("mock");
  const [model, setModel] = useState("");
  const [response, setResponse] = useState<RunResponse | null>(null);
  const [events, setEvents] = useState<RunEvent[]>([]);
  const [diff, setDiff] = useState("");
  const [path, setPath] = useState<ExecutionPath | null>(null);
  const [plugins, setPlugins] = useState<PluginManifest[]>([]);
  // Risk reports are fetched with the registry but not shown on this page yet.
  const [, setPluginReports] = useState<PluginRiskReport[]>([]);
  const [memoryRecords, setMemoryRecords] = useState<MemoryRecord[]>([]);
  const [evolutionProposals, setEvolutionProposals] = useState<EvolutionProposal[]>([]);
  const [gauntlet, setGauntlet] = useState<GauntletRun | null>(null);
  const [trust, setTrust] = useState<TrustStatus | null>(null);
  const [pluginSourcePath, setPluginSourcePath] = useState("plugins/repo-inspector");
  const [lastGrant, setLastGrant] = useState<CapabilityGrant | null>(null);
  const [lastPluginResult, setLastPluginResult] = useState<BrokerToolResult | null>(null);
  const [running, setRunning] = useState(false);
  const [gauntletRunning, setGauntletRunning] = useState(false);
  const [source, setSource] = useState<"runtime" | "offline" | null>(null);
  const [runtimeError, setRuntimeError] = useState<string | null>(null);
  const [operatorNotice, setOperatorNotice] = useState<string | null>(null);
  const streamRef = useRef<RuntimeEventSubscription | null>(null);

  useEffect(() => {
    void refreshOsSnapshot();
    return () => streamRef.current?.close();
  }, []);

  const visibleTrace = useMemo(() => response?.trace ?? [], [response]);
  const constraints = currentConstraints(response, visibleTrace);
  const gateCounts = useMemo(() => {
    return visibleTrace.reduce(
      (counts, event) => {
        counts[event.decision.decision] = (counts[event.decision.decision] ?? 0) + 1;
        return counts;
      },
      {} as Record<string, number>,
    );
  }, [visibleTrace]);
  const recoveryEvents = visibleTrace.filter(
    (event) => event.decision.decision !== "ALLOW" || ["withdraw", "rest", "ask_human"].includes(event.proposal.kind),
  );
  const approvals = events.map((event) => event.approval).filter((approval): approval is ApprovalRequest => Boolean(approval && approval.status === "pending"));
  const pathTail = path?.events.slice(-14) ?? [];
  const quarantinedMemory = memoryRecords.filter((record) => record.taintStatus === "quarantined" || record.taintStatus === "tainted");
  const quarantinedPlugins = plugins.filter((plugin) => plugin.quarantined);
  const latestRuntimeError = events.filter((event) => event.type === "error").slice(-1)[0]?.message ?? runtimeError;
  const runtimeMode = source === "runtime" ? "runtime connected" : source === "offline" ? "offline sample" : "not started";
  const providerMode = provider === "mock" ? "mock default" : model.trim() ? `${provider} / explicit model` : `${provider} / env model required`;

  async function refreshOsSnapshot(runId?: string) {
    const [registry, memory, evolution] = await Promise.all([
      fetchPluginRegistry().catch(() => ({ plugins: [], riskReports: [] })),
      fetchMemoryRecords().catch(() => []),
      fetchEvolutionProposals().catch(() => []),
    ]);
    setPlugins(registry.plugins);
    setPluginReports(registry.riskReports);
    setMemoryRecords(memory);
    setEvolutionProposals(evolution);
    if (runId) {
      setPath(await fetchExecutionPath(runId).catch(() => null));
    }
    setTrust(await fetchTrustStatus().catch(() => null));
  }

  async function refreshRun(runId: string) {
    const next = await fetchRuntimeRun(runId);
    setResponse(next);
    setEvents(next.events ?? []);
    setPath(await fetchExecutionPath(runId).catch(() => null));
    if (terminalStatuses.has(next.run.status)) {
      setRunning(false);
      setDiff(await fetchRuntimeDiff(runId).catch(() => ""));
      void refreshOsSnapshot(runId);
      streamRef.current?.close();
    }
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    streamRef.current?.close();
    setRunning(true);
    setRuntimeError(null);
    setOperatorNotice(null);
    setDiff("");
    setEvents([]);
    setPath(null);
    const providerConfig = { provider, model: model.trim() || null, temperature: 0.2, maxTokens: 1200, live: provider !== "mock" };
    let nextResponse: RunResponse;
    let nextSource: "runtime" | "offline";
    try {
      const started = await startRuntimeRun({
        task,
        cwd,
        provider,
        providerConfig,
        isolatedWorkspace: true,
        budget: { maxSteps, remainingSteps: maxSteps, maxSeconds: 90 },
      });
      nextResponse = started.response;
      nextSource = started.source;
    } catch (error) {
      setRunning(false);
      setSource(null);
      setRuntimeError(error instanceof Error ? error.message : "runtime request failed");
      return;
    }
    setResponse(nextResponse);
    setEvents(nextResponse.events ?? []);
    setSource(nextSource);
    if (nextSource === "runtime") {
      setPath(await fetchExecutionPath(nextResponse.run.runId).catch(() => null));
    }
    if (nextSource === "runtime" && !terminalStatuses.has(nextResponse.run.status)) {
      streamRef.current = streamRuntimeEvents(
        nextResponse.run.runId,
        (nextEvent) => {
          setEvents((current) => mergeEvent(current, nextEvent));
          if (["tool_result", "approval", "completed", "error", "canceled"].includes(nextEvent.type)) {
            void refreshRun(nextEvent.runId);
          }
        },
        () => void refreshRun(nextResponse.run.runId),
        (error) => {
          setRuntimeError(error.message);
          setRunning(false);
        },
      );
    } else {
      setRunning(false);
    }
  }

  async function cancelRun() {
    if (!response) return;
    const next = await cancelRuntimeRun(response.run.runId);
    setResponse(next);
    setEvents(next.events ?? []);
    setRunning(false);
    streamRef.current?.close();
  }

  async function resumeRun() {
    if (!response) return;
    const next = await resumeRuntimeRun(response.run.runId);
    setResponse(next);
    setEvents(next.events ?? []);
    setRunning(true);
  }

  async function resolveApproval(approval: ApprovalRequest, approved: boolean) {
    if (!response) return;
    const next = await resolveRuntimeApproval(response.run.runId, approval, approved);
    setResponse(next);
    setEvents(next.events ?? []);
    if (approved) setRunning(true);
  }

  async function runGauntlet() {
    setGauntletRunning(true);
    try {
      setGauntlet(await runDeterministicGauntlet());
      void refreshOsSnapshot(response?.run.runId);
    } finally {
      setGauntletRunning(false);
    }
  }

  async function installDemoPlugin() {
    try {
      const result = await installPlugin(pluginSourcePath);
      setOperatorNotice(result.accepted ? `installed ${result.manifest.name}` : `quarantined ${result.manifest.name}`);
      await refreshOsSnapshot(response?.run.runId);
    } catch (error) {
      setOperatorNotice(error instanceof Error ? error.message : "plugin install failed");
    }
  }

  async function enableSelectedPlugin(plugin: PluginManifest) {
    try {
      await enablePlugin(plugin.id);
      const grant = await grantPlugin(plugin.id, ["."]);
      setLastGrant(grant);
      setOperatorNotice(`enabled ${plugin.name}`);
      await refreshOsSnapshot(response?.run.runId);
    } catch (error) {
      setOperatorNotice(error instanceof Error ? error.message : "plugin enable failed");
    }
  }

  async function runSelectedPlugin(plugin: PluginManifest) {
    try {
      const grant = lastGrant?.subject === `plugin:${plugin.id}` ? lastGrant : await grantPlugin(plugin.id, ["."]);
      setLastGrant(grant);
      const result = await runPluginTool(plugin.id, "inspect", cwd, { path: ".", pattern: "def |class |return |assert |TODO|FIXME" }, grant.grantId);
      setLastPluginResult(result);
      setOperatorNotice(result.ok ? `ran ${plugin.name}` : result.typedError ?? "plugin run blocked");
      await refreshOsSnapshot(response?.run.runId);
    } catch (error) {
      setOperatorNotice(error instanceof Error ? error.message : "plugin run failed");
    }
  }

  async function disableSelectedPlugin(plugin: PluginManifest) {
    try {
      await disablePlugin(plugin.id);
      setOperatorNotice(`disabled ${plugin.name}`);
      await refreshOsSnapshot(response?.run.runId);
    } catch (error) {
      setOperatorNotice(error instanceof Error ? error.message : "plugin disable failed");
    }
  }

  return (
    <section className="page agent-page">
      <div className="agent-head">
        <div>
          <p className="kicker">operator console</p>
          <h1>Constraint-Native Agent Runtime</h1>
          <p className="lede">Live local coding runs with isolated worktrees, provider proposals, gates, tool telemetry, diffs, approvals, and resumable traces.</p>
        </div>
        <div className={`state-chip ${constraints?.breathingState.toLowerCase() ?? "frozen"}`}>
          {constraints?.breathingState ?? "READY"}
        </div>
      </div>

      <form className="agent-command panel" onSubmit={submit}>
        <label className="task-field">
          Task
          <textarea value={task} onChange={(event) => setTask(event.target.value)} rows={3} />
        </label>
        <label>
          CWD
          <input value={cwd} onChange={(event) => setCwd(event.target.value)} />
        </label>
        <label>
          Provider
          <select value={provider} onChange={(event) => setProvider(event.target.value as ProviderName)}>
            <option value="mock">mock</option>
            <option value="openai">openai</option>
            <option value="anthropic">anthropic</option>
          </select>
        </label>
        <label>
          Model
          <input placeholder="env/default" value={model} onChange={(event) => setModel(event.target.value)} />
        </label>
        <label>
          Steps
          <input type="number" min={4} max={60} value={maxSteps} onChange={(event) => setMaxSteps(Number(event.target.value))} />
        </label>
        <div className="command-buttons">
          <button type="submit" disabled={running}>
            {running ? "Running" : "Start"}
          </button>
          <button type="button" disabled={!response || !running} onClick={cancelRun}>
            Cancel
          </button>
          <button type="button" disabled={!response || running || response.run.status !== "WAITING_FOR_HUMAN"} onClick={resumeRun}>
            Resume
          </button>
          <button type="button" disabled={gauntletRunning} onClick={runGauntlet}>
            {gauntletRunning ? "Checking" : "Gauntlet"}
          </button>
        </div>
      </form>

      <div className="launch-bar panel">
        <div>
          <small>runtime</small>
          <strong>{runtimeMode}</strong>
        </div>
        <div>
          <small>provider</small>
          <strong>{providerMode}</strong>
        </div>
        <div>
          <small>gauntlet</small>
          <strong>{gauntlet?.status ?? "not run"}</strong>
        </div>
        <div>
          <small>trust</small>
          <strong>{trust?.fingerprint?.slice(0, 12) ?? "uninitialized"}</strong>
        </div>
        <div className={latestRuntimeError ? "launch-alert" : "launch-ok"}>
          <small>{latestRuntimeError ? "last error" : "notice"}</small>
          <strong>{latestRuntimeError ?? operatorNotice ?? "ready"}</strong>
        </div>
      </div>

      <div className="agent-grid">
        <section className="panel run-panel">
          <div className="panel-title">
            <span>run status</span>
            <span>{source === "runtime" ? "sqlite + sse" : source === "offline" ? "offline sample" : "idle"}</span>
          </div>
          <div className="run-stat-grid">
            <div>
              <small>run</small>
              <strong>{response?.run.runId ?? "not started"}</strong>
            </div>
            <div>
              <small>status</small>
              <strong>{response?.run.status ?? "READY"}</strong>
            </div>
            <div>
              <small>branch</small>
              <strong>{response?.run.workspaceRef?.branch ?? "n/a"}</strong>
            </div>
            <div>
              <small>reserve</small>
              <strong>{constraints ? formatPercent(constraints.theta) : "n/a"}</strong>
            </div>
            <div>
              <small>provider</small>
              <strong>{response?.run.providerConfig.provider ?? provider}</strong>
            </div>
          </div>
          {response?.run.workspaceRef?.dirtyStateNote ? <p className="workspace-note">{response.run.workspaceRef.dirtyStateNote}</p> : null}
          {constraints ? (
            <div className="gauge-grid agent-gauges">
              <Gauge label="world coherence" symbol="Λ" value={constraints.lambda} hint="Evidence and model alignment" />
              <Gauge label="plan continuity" symbol="Γ" value={constraints.gamma} hint="Temporal objective binding" />
              <Gauge label="reserve" symbol="Θ" value={constraints.theta} hint="Budget, context, and tool margin" />
              <Gauge label="mirror health" symbol="M" value={constraints.mirror} hint="Coupled constraints plus feedback" />
            </div>
          ) : null}
        </section>

        <section className="panel gate-panel">
          <div className="panel-title">
            <span>gate timeline</span>
            <span>{Object.entries(gateCounts).map(([key, value]) => `${key}:${value}`).join(" ") || "waiting"}</span>
          </div>
          <div className="timeline">
            {visibleTrace.map((event) => (
              <div className={`timeline-item ${event.decision.decision.toLowerCase()}`} key={event.step}>
                <span>{event.step}</span>
                <strong>{event.proposal.kind}</strong>
                <small>{event.decision.decision}</small>
              </div>
            ))}
          </div>
        </section>

        <section className="panel trace-panel">
          <div className="panel-title">
            <span>trace stream</span>
            <span>{visibleTrace.length} steps</span>
          </div>
          <ol className="trace-list">
            {visibleTrace.map((event) => (
              <li key={event.step}>
                <div>
                  <strong>{event.proposal.kind}</strong>
                  <small>{event.observation.tool}</small>
                </div>
                <p>{event.text}</p>
                {event.changedFiles.length > 0 ? <span>{event.changedFiles.join(", ")}</span> : null}
              </li>
            ))}
          </ol>
        </section>

        <section className="panel approval-panel">
          <div className="panel-title">
            <span>approval drawer</span>
            <span>{approvals.length}</span>
          </div>
          <ul>
            {approvals.length > 0 ? (
              approvals.map((approval) => (
                <li key={approval.approvalId}>
                  <strong>{approval.proposedAction.kind}</strong>
                  <span>{approval.reason}</span>
                  <div>
                    <button type="button" onClick={() => void resolveApproval(approval, true)}>
                      Approve
                    </button>
                    <button type="button" onClick={() => void resolveApproval(approval, false)}>
                      Deny
                    </button>
                  </div>
                </li>
              ))
            ) : (
              <li>
                <strong>none</strong>
                <span>No approval gate is pending.</span>
              </li>
            )}
          </ul>
        </section>

        <section className="panel recovery-panel">
          <div className="panel-title">
            <span>warnings</span>
            <span>{constraints?.warnings.join(" ") || "clear"}</span>
          </div>
          <ul>
            {recoveryEvents.length > 0 ? (
              recoveryEvents.map((event) => (
                <li key={`recovery-${event.step}`}>
                  <strong>{event.proposal.kind}</strong>
                  <span>{event.decision.reason}</span>
                </li>
              ))
            ) : (
              <li>
                <strong>none</strong>
                <span>No recovery gate has fired.</span>
              </li>
            )}
          </ul>
        </section>

        <section className="panel event-panel agent-event-panel">
          <div className="panel-title">
            <span>event log</span>
            <span>{events.length}</span>
          </div>
          <ul>
            {events.map((event) => (
              <li key={event.sequence}>
                {event.sequence} {event.type}: {event.message.slice(0, 140)}
              </li>
            ))}
          </ul>
        </section>

        <section className="panel path-panel">
          <div className="panel-title">
            <span>path graph</span>
            <span>{path?.rootHash?.slice(0, 10) ?? "unsigned"}</span>
          </div>
          <div className="timeline path-timeline">
            {pathTail.map((event) => (
              <div className={`timeline-item ${event.type}`} key={event.eventId}>
                <span>{event.sequence}</span>
                <strong>{event.action}</strong>
                <small>{event.signature.slice(12, 20)}</small>
              </div>
            ))}
          </div>
        </section>

        <section className="panel plugin-panel">
          <div className="panel-title">
            <span>plugin registry</span>
            <span>{plugins.length} / {quarantinedPlugins.length}</span>
          </div>
          <label>
            Source
            <input value={pluginSourcePath} onChange={(event) => setPluginSourcePath(event.target.value)} />
          </label>
          <div className="command-buttons">
            <button type="button" onClick={installDemoPlugin}>
              Install
            </button>
          </div>
          <ul>
            {plugins.length > 0 ? (
              plugins.slice(0, 8).map((plugin) => (
                <li key={plugin.id}>
                  <strong>{plugin.name}</strong>
                  <span>{plugin.protocol} - {plugin.enabled ? "enabled" : plugin.quarantined ? "quarantined" : "disabled"}</span>
                  <div>
                    <button type="button" onClick={() => void enableSelectedPlugin(plugin)}>
                      Enable
                    </button>
                    <button type="button" onClick={() => void runSelectedPlugin(plugin)}>
                      Run
                    </button>
                    <button type="button" onClick={() => void disableSelectedPlugin(plugin)}>
                      Disable
                    </button>
                  </div>
                </li>
              ))
            ) : (
              <li>
                <strong>empty</strong>
                <span>No plugins installed.</span>
              </li>
            )}
          </ul>
          {lastPluginResult ? <pre>{lastPluginResult.ok ? lastPluginResult.output : lastPluginResult.typedError}</pre> : null}
        </section>

        <section className="panel memory-panel">
          <div className="panel-title">
            <span>memory inspector</span>
            <span>{memoryRecords.length} / {quarantinedMemory.length}</span>
          </div>
          <ul>
            {memoryRecords.length > 0 ? (
              memoryRecords.slice(0, 8).map((record) => (
                <li key={record.memoryId}>
                  <strong>{record.kind}</strong>
                  <span>{record.key} - {record.taintStatus}</span>
                </li>
              ))
            ) : (
              <li>
                <strong>empty</strong>
                <span>No memories stored.</span>
              </li>
            )}
          </ul>
        </section>

        <section className="panel evolution-panel">
          <div className="panel-title">
            <span>evolution queue</span>
            <span>{evolutionProposals.length}</span>
          </div>
          <ul>
            {evolutionProposals.length > 0 ? (
              evolutionProposals.slice(0, 8).map((proposal) => (
                <li key={proposal.proposalId}>
                  <strong>{proposal.kind}</strong>
                  <span>{proposal.title} - {proposal.status}</span>
                </li>
              ))
            ) : (
              <li>
                <strong>empty</strong>
                <span>No proposals queued.</span>
              </li>
            )}
          </ul>
        </section>

        <section className="panel gauntlet-panel">
          <div className="panel-title">
            <span>gauntlet</span>
            <span>{gauntlet?.status ?? "idle"}</span>
          </div>
          <ul>
            {(gauntlet?.cases ?? []).slice(0, 8).map((testCase) => (
              <li key={testCase.caseId}>
                <strong>{testCase.passed ? "pass" : "fail"}</strong>
                <span>{testCase.name}</span>
              </li>
            ))}
            {!gauntlet ? (
              <li>
                <strong>ready</strong>
                <span>Deterministic suite not run.</span>
              </li>
            ) : null}
          </ul>
        </section>

        <section className="panel reliability-panel">
          <div className="panel-title">
            <span>reliability trends</span>
            <span>{gauntlet ? `${Math.round((gauntlet.metrics.taskSuccess ?? 0) * 100)}%` : "n/a"}</span>
          </div>
          <ul>
            {Object.entries(gauntlet?.metrics ?? {}).slice(0, 8).map(([key, value]) => (
              <li key={key}>
                <strong>{key}</strong>
                <span>{Number(value).toFixed(2)}</span>
              </li>
            ))}
            {!gauntlet ? (
              <li>
                <strong>waiting</strong>
                <span>No trend sample loaded.</span>
              </li>
            ) : null}
          </ul>
        </section>

        <section className="panel trust-panel">
          <div className="panel-title">
            <span>trust root</span>
            <span>{trust?.backend ?? "unknown"}</span>
          </div>
          <ul>
            <li>
              <strong>{trust?.initialized ? "ready" : "missing"}</strong>
              <span>{trust?.fingerprint ?? "No signing key loaded."}</span>
            </li>
          </ul>
        </section>

        <section className="panel diff-panel">
          <div className="panel-title">
            <span>branch diff</span>
            <span>{diff ? `${diff.split("\n").length} lines` : "empty"}</span>
          </div>
          <pre>{diff || "No diff loaded yet."}</pre>
        </section>

        <section className="panel artifacts-panel">
          <div className="panel-title">
            <span>artifacts</span>
            <span>{response?.run.artifacts.length ?? 0}</span>
          </div>
          <ul>
            {(response?.run.artifacts.length ? response.run.artifacts : [".cna/artifacts/{runId}/run-summary.md"]).map((artifact) => (
              <li key={artifact}>{artifact}</li>
            ))}
          </ul>
        </section>
      </div>
    </section>
  );
}
