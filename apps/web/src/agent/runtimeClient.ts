import { createSampleRun } from "./sampleRun";
import type {
  ApprovalRequest,
  EvolutionProposal,
  ExecutionPath,
  GauntletRun,
  MemoryRecord,
  BrokerToolResult,
  CapabilityGrant,
  PluginInstallResponse,
  PluginManifest,
  PluginRiskReport,
  RunEvent,
  RunRequest,
  RunResponse,
  TrustStatus,
} from "./runtimeTypes";

const runtimeBaseUrl = import.meta.env.VITE_RUNTIME_URL ?? "http://127.0.0.1:8000";
const runtimeToken = import.meta.env.VITE_CNA_LOCAL_API_TOKEN as string | undefined;
const terminalEventTypes = new Set(["completed", "error", "canceled"]);

export interface RuntimeEventSubscription {
  close(): void;
}

export class RuntimeRequestError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "RuntimeRequestError";
  }
}

export async function startRuntimeRun(request: RunRequest): Promise<{ response: RunResponse; source: "runtime" | "offline" }> {
  try {
    const result = await runtimeFetch("/runs", {
      method: "POST",
      headers: jsonHeaders(),
      body: JSON.stringify(request),
    });
    if (!result.ok) {
      const detail = await result.text().catch(() => "");
      throw new RuntimeRequestError(`runtime returned ${result.status}${detail ? `: ${detail.slice(0, 240)}` : ""}`);
    }
    return { response: (await result.json()) as RunResponse, source: "runtime" };
  } catch (error) {
    if (error instanceof RuntimeRequestError) throw error;
    if (!(error instanceof TypeError)) {
      throw new RuntimeRequestError(error instanceof Error ? error.message : "runtime request failed");
    }
    return { response: createSampleRun(request.task, request.cwd), source: "offline" };
  }
}

export async function fetchRuntimeRun(runId: string): Promise<RunResponse> {
  const result = await runtimeFetch(`/runs/${runId}`);
  if (!result.ok) throw new Error(`runtime returned ${result.status}`);
  return (await result.json()) as RunResponse;
}

export async function cancelRuntimeRun(runId: string): Promise<RunResponse> {
  const result = await runtimeFetch(`/runs/${runId}/cancel`, { method: "POST" });
  if (!result.ok) throw new Error(`runtime returned ${result.status}`);
  return (await result.json()) as RunResponse;
}

export async function resumeRuntimeRun(runId: string): Promise<RunResponse> {
  const result = await runtimeFetch(`/runs/${runId}/resume`, { method: "POST" });
  if (!result.ok) throw new Error(`runtime returned ${result.status}`);
  return (await result.json()) as RunResponse;
}

export async function fetchRuntimeDiff(runId: string): Promise<string> {
  const result = await runtimeFetch(`/runs/${runId}/diff`);
  if (!result.ok) throw new Error(`runtime returned ${result.status}`);
  const payload = (await result.json()) as { diff: string };
  return payload.diff;
}

export async function fetchExecutionPath(runId: string): Promise<ExecutionPath> {
  const result = await runtimeFetch(`/runs/${runId}/path`);
  if (!result.ok) throw new Error(`runtime returned ${result.status}`);
  return (await result.json()) as ExecutionPath;
}

export async function fetchPluginRegistry(): Promise<{ plugins: PluginManifest[]; riskReports: PluginRiskReport[] }> {
  const result = await runtimeFetch("/plugins");
  if (!result.ok) throw new Error(`runtime returned ${result.status}`);
  return (await result.json()) as { plugins: PluginManifest[]; riskReports: PluginRiskReport[] };
}

export async function installPlugin(sourcePath: string, requestedProtocol?: "native-json" | "mcp-stdio", enableAfterInstall = false): Promise<PluginInstallResponse> {
  const result = await runtimeFetch("/plugins/install", {
    method: "POST",
    headers: jsonHeaders(),
    body: JSON.stringify({ sourcePath, requestedProtocol, enableAfterInstall }),
  });
  if (!result.ok) throw new Error(`runtime returned ${result.status}`);
  return (await result.json()) as PluginInstallResponse;
}

export async function enablePlugin(pluginId: string): Promise<PluginManifest> {
  const result = await runtimeFetch(`/plugins/${pluginId}/enable`, {
    method: "POST",
    headers: jsonHeaders(),
    body: JSON.stringify({ confirm: true }),
  });
  if (!result.ok) throw new Error(`runtime returned ${result.status}`);
  return (await result.json()) as PluginManifest;
}

export async function disablePlugin(pluginId: string): Promise<PluginManifest> {
  const result = await runtimeFetch(`/plugins/${pluginId}/disable`, { method: "POST" });
  if (!result.ok) throw new Error(`runtime returned ${result.status}`);
  return (await result.json()) as PluginManifest;
}

export async function grantPlugin(pluginId: string, pathPolicies: string[] = ["."]): Promise<CapabilityGrant> {
  const result = await runtimeFetch(`/plugins/${pluginId}/grant`, {
    method: "POST",
    headers: jsonHeaders(),
    body: JSON.stringify({ capability: "plugin.tool.call", scopes: ["plugin.tool.call"], pathPolicies, budget: {}, confirm: true }),
  });
  if (!result.ok) throw new Error(`runtime returned ${result.status}`);
  return (await result.json()) as CapabilityGrant;
}

export async function runPluginTool(
  pluginId: string,
  toolName: string,
  cwd: string,
  args: Record<string, unknown>,
  capabilityId?: string | null,
  persistMemory = false,
  approvalIds: string[] = [],
): Promise<BrokerToolResult> {
  const result = await runtimeFetch(`/plugins/${pluginId}/tools/${toolName}`, {
    method: "POST",
    headers: jsonHeaders(),
    body: JSON.stringify({ cwd, arguments: args, capabilityId, persistMemory, approvalId: approvalIds[0] ?? null, approvalIds }),
  });
  if (!result.ok) throw new Error(`runtime returned ${result.status}`);
  return (await result.json()) as BrokerToolResult;
}

export async function fetchTrustStatus(): Promise<TrustStatus> {
  const result = await runtimeFetch("/trust/status");
  if (!result.ok) throw new Error(`runtime returned ${result.status}`);
  return (await result.json()) as TrustStatus;
}

export async function fetchMemoryRecords(): Promise<MemoryRecord[]> {
  const result = await runtimeFetch("/memory");
  if (!result.ok) throw new Error(`runtime returned ${result.status}`);
  return (await result.json()) as MemoryRecord[];
}

export async function fetchEvolutionProposals(): Promise<EvolutionProposal[]> {
  const result = await runtimeFetch("/evolution/proposals");
  if (!result.ok) throw new Error(`runtime returned ${result.status}`);
  return (await result.json()) as EvolutionProposal[];
}

export async function runDeterministicGauntlet(): Promise<GauntletRun> {
  const result = await runtimeFetch("/evals/gauntlet", {
    method: "POST",
    headers: jsonHeaders(),
    body: JSON.stringify({ includeLiveProvider: false, cases: [] }),
  });
  if (!result.ok) throw new Error(`runtime returned ${result.status}`);
  return (await result.json()) as GauntletRun;
}

export async function resolveRuntimeApproval(runId: string, approval: ApprovalRequest, approved: boolean): Promise<RunResponse> {
  const result = await runtimeFetch(`/runs/${runId}/approvals/${approval.approvalId}`, {
    method: "POST",
    headers: jsonHeaders(),
    body: JSON.stringify({ approved }),
  });
  if (!result.ok) throw new Error(`runtime returned ${result.status}`);
  return (await result.json()) as RunResponse;
}

export function streamRuntimeEvents(
  runId: string,
  onEvent: (event: RunEvent) => void,
  onDone?: () => void,
  onError?: (error: Error) => void,
): RuntimeEventSubscription {
  const controller = new AbortController();
  let closed = false;
  let done = false;

  async function stream() {
    try {
      const result = await fetch(`${runtimeBaseUrl}/runs/${runId}/events`, {
        headers: authHeaders(),
        signal: controller.signal,
      });
      if (!result.ok) throw new RuntimeRequestError(`runtime event stream returned ${result.status}`);
      if (!result.body) throw new RuntimeRequestError("runtime event stream did not return a body");
      const reader = result.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";
      while (!closed) {
        const { value, done: readerDone } = await reader.read();
        if (readerDone) break;
        buffer += decoder.decode(value, { stream: true });
        const parsed = drainSSEBuffer(buffer);
        buffer = parsed.remainder;
        for (const event of parsed.events) {
          onEvent(event);
          if (!done && terminalEventTypes.has(event.type)) {
            done = true;
            onDone?.();
          }
        }
      }
      buffer += decoder.decode();
      const parsed = drainSSEBuffer(buffer + "\n\n");
      for (const event of parsed.events) {
        onEvent(event);
        if (!done && terminalEventTypes.has(event.type)) {
          done = true;
          onDone?.();
        }
      }
    } catch (error) {
      if (closed || (error instanceof DOMException && error.name === "AbortError")) return;
      onError?.(error instanceof Error ? error : new Error("runtime event stream failed"));
    }
  }

  void stream();
  return {
    close() {
      closed = true;
      controller.abort();
    },
  };
}

function runtimeFetch(path: string, init: RequestInit = {}): Promise<Response> {
  return fetch(`${runtimeBaseUrl}${path}`, {
    ...init,
    headers: init.headers ?? authHeaders(),
  });
}

function jsonHeaders(): Record<string, string> {
  return { ...authHeaders(), "Content-Type": "application/json" };
}

function authHeaders(): Record<string, string> {
  return runtimeToken ? { "X-CNA-Token": runtimeToken } : {};
}

function drainSSEBuffer(buffer: string): { events: RunEvent[]; remainder: string } {
  const events: RunEvent[] = [];
  const normalized = buffer.replace(/\r\n/g, "\n");
  const blocks = normalized.split("\n\n");
  const remainder = blocks.pop() ?? "";
  for (const block of blocks) {
    const event = parseSSEBlock(block);
    if (event) events.push(event);
  }
  return { events, remainder };
}

function parseSSEBlock(block: string): RunEvent | null {
  const data: string[] = [];
  for (const line of block.split("\n")) {
    if (!line || line.startsWith(":")) continue;
    const separator = line.indexOf(":");
    const field = separator === -1 ? line : line.slice(0, separator);
    const value = separator === -1 ? "" : line.slice(separator + 1).replace(/^ /, "");
    if (field === "data") {
      data.push(value);
    }
  }
  if (data.length === 0) return null;
  return JSON.parse(data.join("\n")) as RunEvent;
}
