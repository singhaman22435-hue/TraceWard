import { NextResponse } from "next/server";
import { z } from "zod";
import { changeUserPassword, requireAuthUser } from "@/lib/auth";
import { checkSlidingWindow, getClientIpFromHeaders } from "@/lib/rate-limit";
import { assertSameOrigin, errorResponse, HttpError } from "@/lib/security";

const ChangePasswordSchema = z.object({
  currentPassword: z.string().min(1).max(128),
  newPassword: z.string().min(8, "New password must be at least 8 characters.").max(128),
});

export async function POST(request: Request) {
  try {
    assertSameOrigin(request);
    const user = await requireAuthUser();
    const ip = getClientIpFromHeaders(request.headers);

    const limit = checkSlidingWindow(`account:pw:${user.id}`, 10, 15 * 60 * 1000);
    if (!limit.allowed) {
      throw new HttpError(429, "Too many password change attempts.", "RATE_LIMITED");
    }

    const body = await request.json().catch(() => null);
    const parsed = ChangePasswordSchema.safeParse(body);
    if (!parsed.success) {
      throw new HttpError(400, parsed.error.issues[0]?.message ?? "Invalid password payload.");
    }

    await changeUserPassword({
      userId: user.id,
      currentPassword: parsed.data.currentPassword,
      newPassword: parsed.data.newPassword,
      keepSessionId: user.sessionId,
      ipAddress: ip,
    });

    return NextResponse.json({ ok: true });
  } catch (error) {
    return errorResponse(error, "Failed to update password.");
  }
}
