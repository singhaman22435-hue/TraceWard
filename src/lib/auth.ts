import { cookies } from "next/headers";
import { recordAuditLog } from "./audit";
import { getDb, withTransaction } from "./db";
import {
  hashPassword,
  hmacHex,
  HttpError,
  newId,
  safeEqualString,
  sha256Hex,
  truncateStr,
  verifyPassword,
} from "./security";

export const SESSION_COOKIE_NAME = "sg_session";
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const MAX_FAILED_LOGINS = 8;
const LOCKOUT_MS = 15 * 60 * 1000;

export interface AuthUser {
  id: string;
  email: string;
  name: string;
  workspaceId: string;
  workspaceName: string;
  role: "owner" | "admin" | "viewer";
  isPlatformAdmin: boolean;
  sessionId?: string;
}

function signSessionToken(rawToken: string): string {
  const sig = hmacHex(rawToken);
  return `${rawToken}.${sig}`;
}

function verifySignedSessionToken(cookieVal: string): string | null {
  const dot = cookieVal.indexOf(".");
  if (dot <= 0) return null;
  const rawToken = cookieVal.slice(0, dot);
  const sig = cookieVal.slice(dot + 1);
  if (!rawToken || !sig) return null;
  const expected = hmacHex(rawToken);
  if (!safeEqualString(sig, expected)) return null;
  return rawToken;
}

function isEnvAdminEmail(email: string): boolean {
  const list = (process.env.ADMIN_EMAILS ?? "")
    .split(",")
    .map((e) => e.trim().toLowerCase())
    .filter(Boolean);
  return list.includes(email.toLowerCase());
}

export async function createUserAccount(input: {
  email: string;
  name: string;
  password: string;
  workspaceName?: string;
  ipAddress?: string;
  userAgent?: string;
}): Promise<{ user: AuthUser; cookieValue: string; expiresAt: Date }> {
  const db = await getDb();
  const normalizedEmail = input.email.trim().toLowerCase();
  const existing = await db
    .prepare("SELECT id FROM users WHERE email = ?")
    .get<{ id: string }>(normalizedEmail);

  if (existing) {
    throw new HttpError(409, "An account with this email already exists.", "EMAIL_EXISTS");
  }

  const now = new Date();
  const nowIso = now.toISOString();
  const expiresAt = new Date(now.getTime() + SESSION_TTL_MS);
  const userId = newId("usr");
  const workspaceId = newId("ws");
  const sessionId = newId("ses");
  const rawToken = `${newId("tok")}_${sha256Hex(`${userId}:${nowIso}:${Math.random()}`)}`;
  const tokenHash = sha256Hex(rawToken);
  const wsName = (input.workspaceName?.trim() || `${input.name.trim()}'s Security Workspace`).slice(
    0,
    80
  );

  let isPlatformAdmin = false;

  await withTransaction(async (tx) => {
    const userCount =
      (await tx.prepare("SELECT COUNT(*) AS cnt FROM users").get<{ cnt: number }>())?.cnt ?? 0;
    isPlatformAdmin = userCount === 0 || isEnvAdminEmail(normalizedEmail);

    await tx
      .prepare(
        `INSERT INTO users (id, email, name, password_hash, is_platform_admin, last_login_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        userId,
        normalizedEmail,
        input.name.trim().slice(0, 80),
        hashPassword(input.password),
        isPlatformAdmin ? 1 : 0,
        nowIso,
        nowIso
      );

    await tx
      .prepare("INSERT INTO workspaces (id, name, owner_id, created_at) VALUES (?, ?, ?, ?)")
      .run(workspaceId, wsName, userId, nowIso);

    await tx
      .prepare(
        "INSERT INTO workspace_members (workspace_id, user_id, role, created_at) VALUES (?, ?, 'owner', ?)"
      )
      .run(workspaceId, userId, nowIso);

    await tx
      .prepare(
        `INSERT INTO sessions (id, user_id, token_hash, ip_address, user_agent, last_seen_at, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        sessionId,
        userId,
        tokenHash,
        input.ipAddress ? truncateStr(input.ipAddress, 64) : null,
        input.userAgent ? truncateStr(input.userAgent, 250) : null,
        nowIso,
        expiresAt.toISOString(),
        nowIso
      );
  });

  await recordAuditLog({
    actorUserId: userId,
    actorEmail: normalizedEmail,
    action: "auth.register",
    targetType: "user",
    targetId: userId,
    ipAddress: input.ipAddress,
    metadata: { workspaceId, isPlatformAdmin },
  });

  return {
    user: {
      id: userId,
      email: normalizedEmail,
      name: input.name.trim().slice(0, 80),
      workspaceId,
      workspaceName: wsName,
      role: "owner",
      isPlatformAdmin,
      sessionId,
    },
    cookieValue: signSessionToken(rawToken),
    expiresAt,
  };
}

export async function loginUserAccount(input: {
  email: string;
  password: string;
  ipAddress?: string;
  userAgent?: string;
}): Promise<{ user: AuthUser; cookieValue: string; expiresAt: Date }> {
  const db = await getDb();
  const normalizedEmail = input.email.trim().toLowerCase();
  const now = new Date();
  const nowIso = now.toISOString();

  const row = await db
    .prepare(
      `SELECT u.id, u.email, u.name, u.password_hash, u.is_platform_admin, u.disabled_at,
              u.failed_login_count, u.locked_until,
              w.id AS workspace_id, w.name AS workspace_name, wm.role
       FROM users u
       JOIN workspace_members wm ON wm.user_id = u.id
       JOIN workspaces w ON w.id = wm.workspace_id
       WHERE u.email = ?
       LIMIT 1`
    )
    .get<{
      id: string;
      email: string;
      name: string;
      password_hash: string;
      is_platform_admin: number;
      disabled_at: string | null;
      failed_login_count: number;
      locked_until: string | null;
      workspace_id: string;
      workspace_name: string;
      role: "owner" | "admin" | "viewer";
    }>(normalizedEmail);

  if (!row) {
    await recordAuditLog({
      actorEmail: normalizedEmail,
      action: "auth.login_failed",
      ipAddress: input.ipAddress,
      metadata: { reason: "unknown_email" },
    });
    throw new HttpError(401, "Invalid email or password.", "INVALID_CREDENTIALS");
  }

  if (row.disabled_at) {
    await recordAuditLog({
      actorUserId: row.id,
      actorEmail: row.email,
      action: "auth.login_blocked_suspended",
      ipAddress: input.ipAddress,
    });
    throw new HttpError(
      403,
      "This account has been suspended by an administrator.",
      "ACCOUNT_SUSPENDED"
    );
  }

  if (row.locked_until && row.locked_until > nowIso) {
    await recordAuditLog({
      actorUserId: row.id,
      actorEmail: row.email,
      action: "auth.login_blocked_lockout",
      ipAddress: input.ipAddress,
    });
    throw new HttpError(
      429,
      "Account temporarily locked due to too many failed attempts. Try again in 15 minutes.",
      "ACCOUNT_LOCKED"
    );
  }

  if (!verifyPassword(input.password, row.password_hash)) {
    const nextFailed = (row.failed_login_count ?? 0) + 1;
    const shouldLock = nextFailed >= MAX_FAILED_LOGINS;
    const lockUntil = shouldLock ? new Date(now.getTime() + LOCKOUT_MS).toISOString() : null;

    await db.prepare("UPDATE users SET failed_login_count = ?, locked_until = ? WHERE id = ?").run(
      shouldLock ? 0 : nextFailed,
      lockUntil,
      row.id
    );

    await recordAuditLog({
      actorUserId: row.id,
      actorEmail: row.email,
      action: shouldLock ? "auth.account_locked" : "auth.login_failed",
      ipAddress: input.ipAddress,
      metadata: { attempts: nextFailed },
    });

    if (shouldLock) {
      throw new HttpError(
        429,
        "Too many failed login attempts. Account locked for 15 minutes.",
        "ACCOUNT_LOCKED"
      );
    }
    throw new HttpError(401, "Invalid email or password.", "INVALID_CREDENTIALS");
  }

  const expiresAt = new Date(now.getTime() + SESSION_TTL_MS);
  const sessionId = newId("ses");
  const rawToken = `${newId("tok")}_${sha256Hex(`${row.id}:${nowIso}:${Math.random()}`)}`;

  await db.prepare("DELETE FROM sessions WHERE expires_at <= ?").run(nowIso);
  await db
    .prepare(
      "UPDATE users SET failed_login_count = 0, locked_until = NULL, last_login_at = ? WHERE id = ?"
    )
    .run(nowIso, row.id);
  await db
    .prepare(
      `INSERT INTO sessions (id, user_id, token_hash, ip_address, user_agent, last_seen_at, expires_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    )
    .run(
      sessionId,
      row.id,
      sha256Hex(rawToken),
      input.ipAddress ? truncateStr(input.ipAddress, 64) : null,
      input.userAgent ? truncateStr(input.userAgent, 250) : null,
      nowIso,
      expiresAt.toISOString(),
      nowIso
    );

  await recordAuditLog({
    actorUserId: row.id,
    actorEmail: row.email,
    action: "auth.login_success",
    ipAddress: input.ipAddress,
  });

  return {
    user: {
      id: row.id,
      email: row.email,
      name: row.name,
      workspaceId: row.workspace_id,
      workspaceName: row.workspace_name,
      role: row.role,
      isPlatformAdmin: Boolean(row.is_platform_admin),
      sessionId,
    },
    cookieValue: signSessionToken(rawToken),
    expiresAt,
  };
}

export async function resolveSessionCookie(
  cookieValue: string | undefined
): Promise<AuthUser | null> {
  if (!cookieValue) return null;
  const rawToken = verifySignedSessionToken(cookieValue);
  if (!rawToken) return null;

  const db = await getDb();
  const nowIso = new Date().toISOString();
  const row = await db
    .prepare(
      `SELECT u.id, u.email, u.name, u.is_platform_admin, u.disabled_at,
              w.id AS workspace_id, w.name AS workspace_name, wm.role, s.id AS session_id
       FROM sessions s
       JOIN users u ON u.id = s.user_id
       JOIN workspace_members wm ON wm.user_id = u.id
       JOIN workspaces w ON w.id = wm.workspace_id
       WHERE s.token_hash = ? AND s.expires_at > ? AND u.disabled_at IS NULL
       LIMIT 1`
    )
    .get<{
      id: string;
      email: string;
      name: string;
      is_platform_admin: number;
      disabled_at: string | null;
      workspace_id: string;
      workspace_name: string;
      role: "owner" | "admin" | "viewer";
      session_id: string;
    }>(sha256Hex(rawToken), nowIso);

  if (!row) return null;

  return {
    id: row.id,
    email: row.email,
    name: row.name,
    workspaceId: row.workspace_id,
    workspaceName: row.workspace_name,
    role: row.role,
    isPlatformAdmin: Boolean(row.is_platform_admin),
    sessionId: row.session_id,
  };
}

export async function revokeSessionCookie(cookieValue: string | undefined): Promise<void> {
  if (!cookieValue) return;
  const rawToken = verifySignedSessionToken(cookieValue);
  if (!rawToken) return;
  const db = await getDb();
  await db.prepare("DELETE FROM sessions WHERE token_hash = ?").run(sha256Hex(rawToken));
}

export async function changeUserPassword(params: {
  userId: string;
  currentPassword: string;
  newPassword: string;
  keepSessionId?: string;
  ipAddress?: string;
}): Promise<void> {
  const db = await getDb();
  const user = await db
    .prepare("SELECT id, email, password_hash FROM users WHERE id = ? LIMIT 1")
    .get<{ id: string; email: string; password_hash: string }>(params.userId);

  if (!user || !verifyPassword(params.currentPassword, user.password_hash)) {
    throw new HttpError(401, "Current password is incorrect.", "INVALID_PASSWORD");
  }

  const nextHash = hashPassword(params.newPassword);
  await withTransaction(async (tx) => {
    await tx.prepare("UPDATE users SET password_hash = ? WHERE id = ?").run(nextHash, user.id);
    if (params.keepSessionId) {
      await tx
        .prepare("DELETE FROM sessions WHERE user_id = ? AND id != ?")
        .run(user.id, params.keepSessionId);
    } else {
      await tx.prepare("DELETE FROM sessions WHERE user_id = ?").run(user.id);
    }
  });

  await recordAuditLog({
    actorUserId: user.id,
    actorEmail: user.email,
    action: "auth.password_changed",
    ipAddress: params.ipAddress,
  });
}

export async function getCurrentUser(): Promise<AuthUser | null> {
  const store = await cookies();
  const value = store.get(SESSION_COOKIE_NAME)?.value;
  return resolveSessionCookie(value);
}

export async function requireAuthUser(): Promise<AuthUser> {
  const user = await getCurrentUser();
  if (!user) {
    throw new HttpError(401, "Authentication required.", "UNAUTHORIZED");
  }
  return user;
}

export async function requirePlatformAdmin(): Promise<AuthUser> {
  const user = await requireAuthUser();
  if (!user.isPlatformAdmin) {
    throw new HttpError(403, "Platform administrator privileges required.", "ADMIN_REQUIRED");
  }
  return user;
}
