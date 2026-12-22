import { DatabaseSync } from "node:sqlite";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { Pool, type PoolClient, types } from "pg";

// Parse PostgreSQL / CockroachDB INT8 (OID 20, used for COUNT(*) and INTEGER) as JS number
types.setTypeParser(20, (val: string) => Number(val));

export type DbDialect = "cockroach" | "sqlite";

export interface DbRunResult {
  changes: number;
}

export interface DbStatement {
  get<T = Record<string, unknown>>(...params: unknown[]): Promise<T | undefined>;
  all<T = Record<string, unknown>>(...params: unknown[]): Promise<T[]>;
  run(...params: unknown[]): Promise<DbRunResult>;
}

export interface DbClient {
  readonly dialect: DbDialect;
  prepare(sql: string): DbStatement;
  exec(sql: string): Promise<void>;
}

declare global {
  var __tracewardSqlite: DatabaseSync | undefined;
  var __tracewardPgPool: Pool | undefined;
  var __tracewardDbClient: DbClient | undefined;
  var __tracewardDbInitPromise: Promise<DbClient> | undefined;
  var __tracewardSqliteTxLock: Promise<void> | undefined;
  var __tracewardShutdownHooked: boolean | undefined;
}

const DEFAULT_DB_PATH = path.join(process.cwd(), "data", "sentinelguard.db");

export function getDbPath(): string {
  return process.env.DATABASE_PATH?.trim() || DEFAULT_DB_PATH;
}

export function getDatabaseUrl(): string | null {
  const url = process.env.DATABASE_URL?.trim();
  return url ? url : null;
}

export function getDbDialect(): DbDialect {
  return getDatabaseUrl() ? "cockroach" : "sqlite";
}

export function getDbEngineLabel(): string {
  const url = getDatabaseUrl();
  if (!url) return "SQLite (WAL)";
  const lower = url.toLowerCase();
  if (lower.includes("neon.tech")) return "PostgreSQL (Neon)";
  if (lower.includes("cockroachlabs")) return "CockroachDB";
  return "PostgreSQL";
}

/**
 * Translates SQLite-style `?` parameter placeholders to PostgreSQL/CockroachDB `$1, $2, ...`,
 * skipping single-quoted string literals (`'...'`) and `--` line comments.
 */
export function translateSqlToPostgres(sql: string): string {
  let out = "";
  let paramIndex = 0;
  let inSingleQuote = false;
  let inLineComment = false;

  for (let i = 0; i < sql.length; i++) {
    const ch = sql[i];
    const next = sql[i + 1];

    if (inLineComment) {
      out += ch;
      if (ch === "\n") inLineComment = false;
      continue;
    }

    if (!inSingleQuote && ch === "-" && next === "-") {
      inLineComment = true;
      out += ch;
      continue;
    }

    if (ch === "'") {
      out += ch;
      if (inSingleQuote && next === "'") {
        // Escaped single quote inside string literal
        out += next;
        i++;
      } else {
        inSingleQuote = !inSingleQuote;
      }
      continue;
    }

    if (!inSingleQuote && ch === "?") {
      paramIndex += 1;
      out += `$${paramIndex}`;
      continue;
    }

    out += ch;
  }

  return out;
}

function createSqliteAdapter(sqlite: DatabaseSync): DbClient {
  return {
    dialect: "sqlite",
    prepare(sql: string): DbStatement {
      const stmt = sqlite.prepare(sql);
      return {
        async get<T = Record<string, unknown>>(...params: unknown[]) {
          return stmt.get(...(params as never[])) as T | undefined;
        },
        async all<T = Record<string, unknown>>(...params: unknown[]) {
          return stmt.all(...(params as never[])) as T[];
        },
        async run(...params: unknown[]) {
          const res = stmt.run(...(params as never[]));
          return { changes: Number(res.changes ?? 0) };
        },
      };
    },
    async exec(sql: string) {
      sqlite.exec(sql);
    },
  };
}

function createPgAdapter(queryable: Pool | PoolClient): DbClient {
  return {
    dialect: "cockroach",
    prepare(sql: string): DbStatement {
      const pgSql = translateSqlToPostgres(sql);
      return {
        async get<T = Record<string, unknown>>(...params: unknown[]) {
          const res = await queryable.query(pgSql, params);
          return res.rows[0] as T | undefined;
        },
        async all<T = Record<string, unknown>>(...params: unknown[]) {
          const res = await queryable.query(pgSql, params);
          return res.rows as T[];
        },
        async run(...params: unknown[]) {
          const res = await queryable.query(pgSql, params);
          return { changes: Number(res.rowCount ?? 0) };
        },
      };
    },
    async exec(sql: string) {
      await queryable.query(sql);
    },
  };
}

const SCHEMA_STATEMENTS: string[] = [
  `CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    is_platform_admin INTEGER NOT NULL DEFAULT 0,
    disabled_at TEXT,
    failed_login_count INTEGER NOT NULL DEFAULT 0,
    locked_until TEXT,
    last_login_at TEXT,
    created_at TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    ip_address TEXT,
    user_agent TEXT,
    last_seen_at TEXT,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  )`,
  `CREATE TABLE IF NOT EXISTS workspaces (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    owner_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE
  )`,
  `CREATE TABLE IF NOT EXISTS workspace_members (
    workspace_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'viewer')),
    created_at TEXT NOT NULL,
    PRIMARY KEY (workspace_id, user_id),
    FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  )`,
  `CREATE TABLE IF NOT EXISTS assets (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL,
    name TEXT NOT NULL,
    asset_type TEXT NOT NULL CHECK (asset_type IN ('website', 'api')),
    base_url TEXT NOT NULL,
    hostname TEXT NOT NULL,
    stack_type TEXT NOT NULL DEFAULT 'Generic',
    verify_token TEXT NOT NULL,
    verified_at TEXT,
    security_score INTEGER NOT NULL DEFAULT 100,
    last_scan_at TEXT,
    webhook_url TEXT,
    scan_interval_hours INTEGER NOT NULL DEFAULT 0,
    brute_force_threshold INTEGER NOT NULL DEFAULT 5,
    webhook_secret TEXT,
    last_latency_ms INTEGER,
    ssl_days_remaining INTEGER,
    badge_enabled INTEGER NOT NULL DEFAULT 0,
    public_report_token TEXT,
    verification_method TEXT,
    sdk_connected_at TEXT,
    pages_crawled_count INTEGER NOT NULL DEFAULT 0,
    tracking_token TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE
  )`,
  `CREATE TABLE IF NOT EXISTS api_keys (
    id TEXT PRIMARY KEY,
    asset_id TEXT NOT NULL,
    workspace_id TEXT NOT NULL,
    name TEXT NOT NULL,
    key_prefix TEXT NOT NULL,
    key_hash TEXT NOT NULL UNIQUE,
    last_used_at TEXT,
    revoked_at TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (asset_id) REFERENCES assets(id) ON DELETE CASCADE,
    FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE
  )`,
  `CREATE TABLE IF NOT EXISTS scan_runs (
    id TEXT PRIMARY KEY,
    asset_id TEXT NOT NULL,
    workspace_id TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('running', 'completed', 'failed')),
    score INTEGER,
    summary_json TEXT,
    started_at TEXT NOT NULL,
    completed_at TEXT,
    error_message TEXT,
    FOREIGN KEY (asset_id) REFERENCES assets(id) ON DELETE CASCADE,
    FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE
  )`,
  `CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    asset_id TEXT NOT NULL,
    workspace_id TEXT NOT NULL,
    scan_run_id TEXT NOT NULL,
    code TEXT NOT NULL,
    title TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'resolved', 'ignored')),
    evidence TEXT NOT NULL,
    remediation_slug TEXT NOT NULL,
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    UNIQUE (asset_id, code),
    FOREIGN KEY (asset_id) REFERENCES assets(id) ON DELETE CASCADE,
    FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE
  )`,
  `CREATE TABLE IF NOT EXISTS security_events (
    id TEXT PRIMARY KEY,
    asset_id TEXT NOT NULL,
    workspace_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    source_ip TEXT,
    user_agent TEXT,
    path TEXT,
    method TEXT,
    status_code INTEGER,
    actor TEXT,
    payload_json TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (asset_id) REFERENCES assets(id) ON DELETE CASCADE,
    FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE
  )`,
  `CREATE TABLE IF NOT EXISTS incidents (
    id TEXT PRIMARY KEY,
    asset_id TEXT NOT NULL,
    workspace_id TEXT NOT NULL,
    rule_code TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low')),
    status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'investigating', 'resolved', 'ignored')),
    source_ip TEXT,
    summary TEXT NOT NULL,
    remediation_slug TEXT NOT NULL,
    occurrence_count INTEGER NOT NULL DEFAULT 1,
    notes TEXT,
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    FOREIGN KEY (asset_id) REFERENCES assets(id) ON DELETE CASCADE,
    FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE
  )`,
  `CREATE TABLE IF NOT EXISTS alert_outbox (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    incident_id TEXT,
    channel TEXT NOT NULL CHECK (channel IN ('in_app', 'email_preview', 'webhook')),
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    delivery_status TEXT NOT NULL CHECK (delivery_status IN ('delivered', 'failed', 'skipped')),
    target TEXT,
    error_message TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE,
    FOREIGN KEY (asset_id) REFERENCES assets(id) ON DELETE CASCADE
  )`,
  `CREATE TABLE IF NOT EXISTS audit_logs (
    id TEXT PRIMARY KEY,
    actor_user_id TEXT,
    actor_email TEXT,
    action TEXT NOT NULL,
    target_type TEXT,
    target_id TEXT,
    ip_address TEXT,
    metadata_json TEXT,
    created_at TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS blocked_ips (
    ip TEXT PRIMARY KEY,
    reason TEXT NOT NULL,
    created_by TEXT,
    expires_at TEXT,
    created_at TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS page_visits (
    id TEXT PRIMARY KEY,
    asset_id TEXT NOT NULL,
    workspace_id TEXT NOT NULL,
    visitor_hash TEXT NOT NULL,
    session_id TEXT NOT NULL,
    path TEXT NOT NULL,
    referrer TEXT,
    device_type TEXT NOT NULL DEFAULT 'desktop',
    browser TEXT,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    is_entry INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (asset_id) REFERENCES assets(id) ON DELETE CASCADE,
    FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE
  )`,
  `CREATE TABLE IF NOT EXISTS load_test_runs (
    id TEXT PRIMARY KEY,
    asset_id TEXT NOT NULL,
    workspace_id TEXT NOT NULL,
    source TEXT NOT NULL CHECK (source IN ('cloud_ramp', 'cli_runner')),
    target_path TEXT NOT NULL,
    peak_concurrency INTEGER NOT NULL,
    total_requests INTEGER NOT NULL,
    success_count INTEGER NOT NULL,
    rate_limited_count INTEGER NOT NULL DEFAULT 0,
    blocked_count INTEGER NOT NULL DEFAULT 0,
    error_count INTEGER NOT NULL DEFAULT 0,
    max_rps INTEGER NOT NULL DEFAULT 0,
    estimated_users INTEGER NOT NULL DEFAULT 0,
    p50_ms INTEGER NOT NULL DEFAULT 0,
    p95_ms INTEGER NOT NULL DEFAULT 0,
    p99_ms INTEGER NOT NULL DEFAULT 0,
    cache_hit_ratio INTEGER NOT NULL DEFAULT 0,
    status_note TEXT,
    stages_json TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (asset_id) REFERENCES assets(id) ON DELETE CASCADE,
    FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE
  )`,
  `CREATE INDEX IF NOT EXISTS idx_users_created ON users(created_at ASC)`,
  `CREATE INDEX IF NOT EXISTS idx_sessions_token_hash ON sessions(token_hash)`,
  `CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id)`,
  `CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at)`,
  `CREATE INDEX IF NOT EXISTS idx_assets_workspace ON assets(workspace_id)`,
  `CREATE INDEX IF NOT EXISTS idx_api_keys_hash ON api_keys(key_hash)`,
  `CREATE INDEX IF NOT EXISTS idx_findings_asset_status ON findings(asset_id, status)`,
  `CREATE INDEX IF NOT EXISTS idx_events_asset_created ON security_events(asset_id, created_at DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_events_created ON security_events(created_at DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_incidents_ws_status ON incidents(workspace_id, status, last_seen_at DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_outbox_ws_created ON alert_outbox(workspace_id, created_at DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_logs(actor_user_id, created_at DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_visits_asset_created ON page_visits(asset_id, created_at DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_visits_asset_session ON page_visits(asset_id, session_id)`,
  `CREATE INDEX IF NOT EXISTS idx_load_tests_asset_created ON load_test_runs(asset_id, created_at DESC)`,
];

const COLUMN_MIGRATIONS: Array<[table: string, column: string, definition: string]> = [
  ["users", "is_platform_admin", "INTEGER NOT NULL DEFAULT 0"],
  ["users", "disabled_at", "TEXT"],
  ["users", "failed_login_count", "INTEGER NOT NULL DEFAULT 0"],
  ["users", "locked_until", "TEXT"],
  ["users", "last_login_at", "TEXT"],
  ["sessions", "ip_address", "TEXT"],
  ["sessions", "user_agent", "TEXT"],
  ["sessions", "last_seen_at", "TEXT"],
  ["assets", "scan_interval_hours", "INTEGER NOT NULL DEFAULT 0"],
  ["assets", "brute_force_threshold", "INTEGER NOT NULL DEFAULT 5"],
  ["assets", "webhook_secret", "TEXT"],
  ["assets", "last_latency_ms", "INTEGER"],
  ["assets", "ssl_days_remaining", "INTEGER"],
  ["assets", "badge_enabled", "INTEGER NOT NULL DEFAULT 0"],
  ["assets", "public_report_token", "TEXT"],
  ["assets", "verification_method", "TEXT"],
  ["assets", "sdk_connected_at", "TEXT"],
  ["assets", "pages_crawled_count", "INTEGER NOT NULL DEFAULT 0"],
  ["assets", "tracking_token", "TEXT"],
  ["load_test_runs", "blocked_count", "INTEGER NOT NULL DEFAULT 0"],
];

async function initSchema(client: DbClient): Promise<void> {
  if (client.dialect === "sqlite") {
    await client.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA foreign_keys = ON;
      PRAGMA busy_timeout = 5000;
      PRAGMA synchronous = NORMAL;
      PRAGMA temp_store = MEMORY;
      PRAGMA cache_size = -16000;
    `);
  }

  for (const ddl of SCHEMA_STATEMENTS) {
    await client.exec(ddl);
  }

  for (const [table, column, definition] of COLUMN_MIGRATIONS) {
    if (client.dialect === "cockroach") {
      await client.exec(`ALTER TABLE ${table} ADD COLUMN IF NOT EXISTS ${column} ${definition}`);
    } else {
      const cols = await client.prepare(`PRAGMA table_info(${table})`).all<{ name: string }>();
      if (!cols.some((c) => c.name === column)) {
        await client.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${definition}`);
      }
    }
  }

  await client.exec(
    "CREATE INDEX IF NOT EXISTS idx_assets_report_token ON assets(public_report_token)"
  );
  await client.exec(
    "CREATE INDEX IF NOT EXISTS idx_assets_tracking_token ON assets(tracking_token)"
  );

  // Ensure every existing asset has a browser-safe tw_trk_ tracking token
  const missingTrackers = await client
    .prepare("SELECT id FROM assets WHERE tracking_token IS NULL OR tracking_token = ''")
    .all<{ id: string }>();
  for (const row of missingTrackers) {
    const token = `tw_trk_${crypto.randomBytes(16).toString("base64url")}`;
    await client.prepare("UPDATE assets SET tracking_token = ? WHERE id = ?").run(token, row.id);
  }

  const adminCountRow = await client
    .prepare("SELECT COUNT(*) AS cnt FROM users WHERE is_platform_admin = 1")
    .get<{ cnt: number }>();
  if ((adminCountRow?.cnt ?? 0) === 0) {
    const firstUser = await client
      .prepare("SELECT id FROM users ORDER BY created_at ASC LIMIT 1")
      .get<{ id: string }>();
    if (firstUser) {
      await client
        .prepare("UPDATE users SET is_platform_admin = 1 WHERE id = ?")
        .run(firstUser.id);
    }
  }
}

function buildPgPoolConfig(connectionString: string): ConstructorParameters<typeof Pool>[0] {
  let cleanUrl = connectionString;
  let ssl: boolean | { rejectUnauthorized: boolean } | undefined;
  try {
    const parsed = new URL(connectionString);
    const sslMode = parsed.searchParams.get("sslmode")?.toLowerCase();
    const isLocal =
      parsed.hostname === "localhost" ||
      parsed.hostname === "127.0.0.1" ||
      parsed.hostname === "postgres";

    if (sslMode) {
      parsed.searchParams.delete("sslmode");
      parsed.searchParams.delete("uselibpqcompat");
      cleanUrl = parsed.toString();
    }

    if (sslMode === "disable") {
      ssl = false;
    } else if (sslMode === "verify-full" || sslMode === "verify-ca" || !isLocal) {
      ssl = { rejectUnauthorized: true };
    } else if (sslMode === "require") {
      ssl = { rejectUnauthorized: false };
    }
  } catch {
    ssl = { rejectUnauthorized: true };
  }

  return {
    connectionString: cleanUrl,
    ssl,
    max: 12,
    idleTimeoutMillis: 30_000,
    connectionTimeoutMillis: 15_000,
  };
}

export async function closeDbSafely(): Promise<void> {
  globalThis.__tracewardDbInitPromise = undefined;
  globalThis.__tracewardDbClient = undefined;

  const sqlite = globalThis.__tracewardSqlite;
  if (sqlite) {
    try {
      sqlite.exec("PRAGMA wal_checkpoint(TRUNCATE)");
      sqlite.close();
    } catch {
      // Ignore close errors during teardown
    } finally {
      globalThis.__tracewardSqlite = undefined;
    }
  }

  const pool = globalThis.__tracewardPgPool;
  if (pool) {
    try {
      await pool.end();
    } catch {
      // Ignore pool shutdown errors during teardown
    } finally {
      globalThis.__tracewardPgPool = undefined;
    }
  }
}

function registerShutdownHooks(): void {
  if (
    !globalThis.__tracewardShutdownHooked &&
    process.env.NODE_ENV !== "test" &&
    !process.env.VITEST
  ) {
    globalThis.__tracewardShutdownHooked = true;
    const onExit = () => {
      void closeDbSafely();
    };
    process.once("SIGTERM", onExit);
    process.once("SIGINT", onExit);
  }
}

export async function getDb(): Promise<DbClient> {
  if (globalThis.__tracewardDbClient) {
    return globalThis.__tracewardDbClient;
  }

  if (!globalThis.__tracewardDbInitPromise) {
    globalThis.__tracewardDbInitPromise = (async () => {
      const databaseUrl = getDatabaseUrl();
      let client: DbClient;

      if (databaseUrl) {
        const pool = new Pool(buildPgPoolConfig(databaseUrl));
        globalThis.__tracewardPgPool = pool;
        client = createPgAdapter(pool);
      } else {
        const dbPath = getDbPath();
        fs.mkdirSync(path.dirname(dbPath), { recursive: true });
        const sqlite = new DatabaseSync(dbPath);
        globalThis.__tracewardSqlite = sqlite;
        client = createSqliteAdapter(sqlite);
      }

      await initSchema(client);
      globalThis.__tracewardDbClient = client;
      registerShutdownHooks();
      return client;
    })().catch((err) => {
      globalThis.__tracewardDbInitPromise = undefined;
      throw err;
    });
  }

  return globalThis.__tracewardDbInitPromise;
}

/**
 * Executes `fn` inside a database transaction.
 * - On CockroachDB/PostgreSQL: uses a dedicated PoolClient with BEGIN/COMMIT and retries serialization failures (40001).
 * - On SQLite: serializes concurrent async transactions via a promise mutex using BEGIN IMMEDIATE/COMMIT.
 */
export async function withTransaction<T>(fn: (tx: DbClient) => Promise<T>): Promise<T> {
  const db = await getDb();

  if (db.dialect === "cockroach") {
    const pool = globalThis.__tracewardPgPool;
    if (!pool) {
      throw new Error("CockroachDB pool is not initialized.");
    }

    const maxAttempts = 5;
    for (let attempt = 0; attempt < maxAttempts; attempt++) {
      const client = await pool.connect();
      const txClient = createPgAdapter(client);
      try {
        await client.query("BEGIN");
        const result = await fn(txClient);
        await client.query("COMMIT");
        return result;
      } catch (err) {
        try {
          await client.query("ROLLBACK");
        } catch {
          // Ignore rollback error
        }
        const pgErr = err as { code?: string };
        if (pgErr?.code === "40001" && attempt < maxAttempts - 1) {
          await new Promise((resolve) => setTimeout(resolve, 15 * 2 ** attempt));
          continue;
        }
        throw err;
      } finally {
        client.release();
      }
    }
    throw new Error("CockroachDB transaction exhausted retries.");
  }

  const prev = globalThis.__tracewardSqliteTxLock ?? Promise.resolve();
  let release!: () => void;
  const next = new Promise<void>((resolve) => {
    release = resolve;
  });
  globalThis.__tracewardSqliteTxLock = next;

  await prev;
  try {
    await db.exec("BEGIN IMMEDIATE");
    try {
      const result = await fn(db);
      await db.exec("COMMIT");
      return result;
    } catch (err) {
      try {
        await db.exec("ROLLBACK");
      } catch {
        // Ignore rollback failure
      }
      throw err;
    }
  } finally {
    release();
  }
}
