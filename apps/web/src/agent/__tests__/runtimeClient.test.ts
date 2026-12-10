import { afterEach, describe, expect, it, vi } from "vitest";
import type { RunEvent } from "../runtimeTypes";

function sseResponse(chunks: string[]): Response {
  const encoder = new TextEncoder();
  return new Response(
    new ReadableStream({
      start(controller) {
        for (const chunk of chunks) {
          controller.enqueue(encoder.encode(chunk));
        }
        controller.close();
      },
    }),
    { status: 200, headers: { "Content-Type": "text/event-stream" } },
  );
}

describe("runtimeClient streaming", () => {
  afterEach(() => {
    vi.unstubAllEnvs();
    vi.unstubAllGlobals();
    vi.resetModules();
  });

  it("streams runtime events through fetch with the local API token header", async () => {
    vi.stubEnv("VITE_RUNTIME_URL", "http://runtime.local");
    vi.stubEnv("VITE_CNA_LOCAL_API_TOKEN", "test-token");
    const event: RunEvent = {
      eventId: "event_1",
      runId: "run_1",
      sequence: 7,
      type: "completed",
      message: "done",
      step: null,
      data: {},
      proposal: null,
      decision: null,
      observation: null,
      constraints: null,
      patchSet: null,
      approval: null,
      timestamp: "2026-04-24T00:00:00Z",
    };
    const fetchMock = vi.fn().mockResolvedValue(sseResponse([`id: 7\nevent: completed\ndata: ${JSON.stringify(event)}\n\n`]));
    vi.stubGlobal("fetch", fetchMock);

    const { streamRuntimeEvents } = await import("../runtimeClient");
    const events: RunEvent[] = [];
    const onDone = vi.fn();
    const subscription = streamRuntimeEvents("run_1", (next) => events.push(next), onDone);

    await vi.waitFor(() => expect(events).toHaveLength(1));
    expect(fetchMock).toHaveBeenCalledWith(
      "http://runtime.local/runs/run_1/events",
      expect.objectContaining({
        headers: expect.objectContaining({ "X-CNA-Token": "test-token" }),
      }),
    );
    expect(events[0].sequence).toBe(7);
    expect(onDone).toHaveBeenCalledOnce();
    subscription.close();
  });

  it("surfaces stream authorization failures and closes the subscription", async () => {
    vi.stubEnv("VITE_RUNTIME_URL", "http://runtime.local");
    vi.stubEnv("VITE_CNA_LOCAL_API_TOKEN", "bad-token");
    const fetchMock = vi.fn().mockResolvedValue(new Response("unauthorized", { status: 401 }));
    vi.stubGlobal("fetch", fetchMock);

    const { streamRuntimeEvents } = await import("../runtimeClient");
    const onError = vi.fn();
    const subscription = streamRuntimeEvents("run_1", vi.fn(), vi.fn(), onError);

    await vi.waitFor(() => expect(onError).toHaveBeenCalledOnce());
    expect(onError.mock.calls[0][0]).toBeInstanceOf(Error);
    expect(onError.mock.calls[0][0].message).toContain("401");
    subscription.close();
  });
});
