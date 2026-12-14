import { cookies } from "next/headers";
import { NextResponse } from "next/server";
import { revokeSessionCookie, SESSION_COOKIE_NAME } from "@/lib/auth";
import { assertSameOrigin, errorResponse, isSecureRequest } from "@/lib/security";

export async function POST(request: Request) {
  try {
    assertSameOrigin(request);
    const store = await cookies();
    const value = store.get(SESSION_COOKIE_NAME)?.value;
    await revokeSessionCookie(value);

    const response = NextResponse.json({ ok: true });
    response.cookies.set(SESSION_COOKIE_NAME, "", {
      httpOnly: true,
      sameSite: "lax",
      secure: isSecureRequest(request),
      path: "/",
      maxAge: 0,
    });
    return response;
  } catch (error) {
    return errorResponse(error, "Unable to sign out.");
  }
}
