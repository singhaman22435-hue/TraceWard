import { NextResponse } from "next/server";
import { z } from "zod";
import { assertIpNotBlocked } from "@/lib/audit";
import { createUserAccount, SESSION_COOKIE_NAME } from "@/lib/auth";
import { checkSlidingWindow, getClientIpFromHeaders } from "@/lib/rate-limit";
import { assertSameOrigin, errorResponse, HttpError, isSecureRequest } from "@/lib/security";

const RegisterSchema = z.object({
  email: z.string().trim().email("Please enter a valid email address.").max(120),
  name: z.string().trim().min(2, "Name must be at least 2 characters.").max(80),
  password: z
    .string()
    .min(8, "Password must be at least 8 characters.")
    .max(128, "Password is too long."),
  workspaceName: z.string().trim().min(2).max(80).optional(),
});

export async function POST(request: Request) {
  try {
    assertSameOrigin(request);
    const ip = getClientIpFromHeaders(request.headers);
    await assertIpNotBlocked(ip);

    const limit = checkSlidingWindow(`auth:register:${ip}`, 10, 15 * 60 * 1000);
    if (!limit.allowed) {
      throw new HttpError(429, "Too many registration attempts. Please try again later.", "RATE_LIMITED");
    }

    const body = await request.json().catch(() => null);
    const parsed = RegisterSchema.safeParse(body);
    if (!parsed.success) {
      throw new HttpError(400, parsed.error.issues[0]?.message ?? "Invalid registration input.");
    }

    const { user, cookieValue, expiresAt } = await createUserAccount({
      ...parsed.data,
      ipAddress: ip,
      userAgent: request.headers.get("user-agent") ?? undefined,
    });
    const response = NextResponse.json({ user }, { status: 201 });
    response.cookies.set(SESSION_COOKIE_NAME, cookieValue, {
      httpOnly: true,
      sameSite: "lax",
      secure: isSecureRequest(request),
      path: "/",
      expires: expiresAt,
    });
    return response;
  } catch (error) {
    return errorResponse(error, "Unable to create account.");
  }
}
