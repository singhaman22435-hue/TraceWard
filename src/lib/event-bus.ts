export interface LiveStreamMessage {


  type: "event" | "incident" | "scan" | "alert";
  workspaceId: string;
  assetId: string;
  timestamp: string;
  payload: Record<string, unknown>;
}

type Listener = (msg: LiveStreamMessage) => void;

declare global {
  var __sentinelBusListeners: Map<string, Set<Listener>> | undefined;
}

const MAX_LISTENERS_PER_WORKSPACE = 50;

function getBus(): Map<string, Set<Listener>> {
  if (!globalThis.__sentinelBusListeners) {
    globalThis.__sentinelBusListeners = new Map<string, Set<Listener>>();
  }
  return globalThis.__sentinelBusListeners;
}

export function subscribeWorkspace(workspaceId: string, listener: Listener): () => void {
  const bus = getBus();
  let set = bus.get(workspaceId);
  if (!set) {
    set = new Set<Listener>();
    bus.set(workspaceId, set);
  }
  if (set.size >= MAX_LISTENERS_PER_WORKSPACE) {
    // Drop oldest subscriber to avoid unbounded memory growth
    const first = set.values().next().value;
    if (first) set.delete(first);
  }
  set.add(listener);

  return () => {
    const current = bus.get(workspaceId);
    if (!current) return;
    current.delete(listener);
    if (current.size === 0) {
      bus.delete(workspaceId);
    }
  };
}

export function publishWorkspaceEvent(msg: LiveStreamMessage): void {
  const set = getBus().get(msg.workspaceId);
  if (!set || set.size === 0) return;
  for (const listener of set) {
    try {
      listener(msg);
    } catch {
      // Never let a disconnected SSE client crash the emitter
    }
  }
}
