import { NextResponse } from "next/server";
import { getCurrentUser } from "@/lib/auth";
import { subscribeWorkspace } from "@/lib/event-bus";
import { ensureBackgroundScheduler } from "@/lib/scheduler";

export const dynamic = "force-dynamic";

export async function GET(request: Request) {
  const user = await getCurrentUser();
  if (!user) {
    return NextResponse.json({ error: "Authentication required." }, { status: 401 });
  }

  ensureBackgroundScheduler();

  const encoder = new TextEncoder();
  let unsubscribe: (() => void) | null = null;
  let heartbeat: ReturnType<typeof setInterval> | null = null;

  const cleanup = () => {
    if (heartbeat) {
      clearInterval(heartbeat);
      heartbeat = null;
    }
    if (unsubscribe) {
      unsubscribe();
      unsubscribe = null;
    }
  };

  const stream = new ReadableStream({
    start(controller) {
      const safeEnqueue = (chunk: string) => {
        try {
          controller.enqueue(encoder.encode(chunk));
        } catch {
          cleanup();
        }
      };

      safeEnqueue(
        `event: connected\ndata: ${JSON.stringify({ workspaceId: user.workspaceId, ts: new Date().toISOString() })}\n\n`
      );

      unsubscribe = subscribeWorkspace(user.workspaceId, (msg) => {
        safeEnqueue(`event: ${msg.type}\ndata: ${JSON.stringify(msg)}\n\n`);
      });

      heartbeat = setInterval(() => {
        safeEnqueue(`: heartbeat ${Date.now()}\n\n`);
      }, 20_000);

      request.signal.addEventListener("abort", () => {
        cleanup();
        try {
          controller.close();
        } catch {
          // Already closed
        }
      });
    },
    cancel() {
      cleanup();
    },
  });

  return new Response(stream, {
    headers: {
      "Content-Type": "text/event-stream; charset=utf-8",
      "Cache-Control": "no-cache, no-transform",
      Connection: "keep-alive",
      "X-Accel-Buffering": "no",
    },
  });
}
