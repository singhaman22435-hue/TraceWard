import { NextResponse } from "next/server";
import { z } from "zod";
import { assertIpNotBlocked } from "@/lib/audit";
import { loginUserAccount, SESSION_COOKIE_NAME } from "@/lib/auth";
import { checkSlidingWindow, getClientIpFromHeaders } from "@/lib/rate-limit";
import { assertSameOrigin, errorResponse, HttpError, isSecureRequest } from "@/lib/security";

const LoginSchema = z.object({
  email: z.string().trim().email().max(120),
  password: z.string().min(1).max(128),
});

export async function POST(request: Request) {
  try {
    assertSameOrigin(request);
    const ip = getClientIpFromHeaders(request.headers);
    await assertIpNotBlocked(ip);

    const limit = checkSlidingWindow(`auth:login:${ip}`, 20, 15 * 60 * 1000);
    if (!limit.allowed) {
      throw new HttpError(429, "Too many login attempts. Please wait a few minutes.", "RATE_LIMITED");
    }

    const body = await request.json().catch(() => null);
    const parsed = LoginSchema.safeParse(body);
    if (!parsed.success) {
      throw new HttpError(400, "Valid email and password are required.");
    }

    const { user, cookieValue, expiresAt } = await loginUserAccount({
      ...parsed.data,
      ipAddress: ip,
      userAgent: request.headers.get("user-agent") ?? undefined,
    });
    const response = NextResponse.json({ user });
    response.cookies.set(SESSION_COOKIE_NAME, cookieValue, {
      httpOnly: true,
      sameSite: "lax",
      secure: isSecureRequest(request),
      path: "/",
      expires: expiresAt,
    });
    return response;
  } catch (error) {
    return errorResponse(error, "Unable to sign in.");
  }
}
