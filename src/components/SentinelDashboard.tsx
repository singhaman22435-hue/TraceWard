"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  BarChart3,
  Bell,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Clock,
  Code2,
  Copy,
  Database,
  Download,
  Eye,
  Gauge,
  Globe,
  KeyRound,
  LayoutDashboard,
  Lock,
  LogOut,
  Menu,
  Monitor,
  Play,
  Plus,
  RefreshCw,
  Search,
  Settings,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  Sparkles,
  Terminal,
  Trash2,
  Users,
  Wrench,
  X,
  Zap,
} from "lucide-react";
import type { AuthUser } from "@/lib/auth";
import type { FixGuide } from "@/lib/fix-guides";
import { BrandLogo } from "./BrandLogo";
import { ModalDialog } from "./ModalDialog";

interface AssetSummary {
  id: string;
  name: string;
  asset_type: "website" | "api";
  base_url: string;
  hostname: string;
  stack_type: string;
  verify_token: string;
  verified_at: string | null;
  security_score: number;
  last_scan_at: string | null;
  webhook_url: string | null;
  webhook_secret?: string | null;
  last_latency_ms?: number | null;
  ssl_days_remaining?: number | null;
  badge_enabled?: number;
  public_report_token?: string | null;
  verification_method?: string | null;
  sdk_connected_at?: string | null;
  pages_crawled_count?: number;
  tracking_token?: string | null;
  scan_interval_hours?: number;
  brute_force_threshold?: number;
  open_findings: number;
  open_incidents: number;
  total_events: number;
}

interface FindingRow {
  id: string;
  code: string;
  title: string;
  category: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  status: "open" | "resolved" | "ignored";
  evidence: string;
  remediation_slug: string;
  last_seen_at: string;
  fixGuide: {
    guide: FixGuide;
    primarySnippet: { label: string; code: string };
  };
}

interface IncidentRow {
  id: string;
  asset_id: string;
  rule_code: string;
  title: string;
  severity: "critical" | "high" | "medium" | "low";
  status: "open" | "investigating" | "resolved" | "ignored";
  source_ip: string | null;
  summary: string;
  occurrence_count: number;
  notes: string | null;
  last_seen_at: string;
  fixGuide: {
    guide: FixGuide;
    primarySnippet: { label: string; code: string };
  };
}

interface SecurityEventRow {
  id: string;
  event_type: string;
  severity: string;
  source_ip: string | null;
  path: string | null;
  method: string | null;
  status_code: number | null;
  actor: string | null;
  created_at: string;
}

interface ApiKeyRow {
  id: string;
  name: string;
  key_prefix: string;
  last_used_at: string | null;
  revoked_at: string | null;
  created_at: string;
}

interface OutboxRow {
  id: string;
  asset_name: string;
  channel: "in_app" | "email_preview" | "webhook";
  severity: string;
  title: string;
  body: string;
  delivery_status: string;
  target: string | null;
  error_message: string | null;
  created_at: string;
}

interface ScanRunRow {
  id: string;
  status: "running" | "completed" | "failed";
  score: number | null;
  summary_json: string | null;
  started_at: string;
  completed_at: string | null;
  error_message: string | null;
}

interface WorkspaceMemberRow {
  user_id: string;
  role: "owner" | "admin" | "viewer";
  created_at: string;
  email: string;
  name: string;
  last_login_at: string | null;
}

interface SessionRow {
  id: string;
  ip_address: string | null;
  user_agent: string | null;
  last_seen_at: string | null;
  expires_at: string;
  created_at: string;
  isCurrent: boolean;
}

interface AdminUserRow {
  id: string;
  email: string;
  name: string;
  is_platform_admin: number;
  disabled_at: string | null;
  failed_login_count: number;
  locked_until: string | null;
  last_login_at: string | null;
  created_at: string;
  workspace_name: string | null;
  role: string | null;
  asset_count: number;
  active_sessions: number;
}

interface AdminAuditRow {
  id: string;
  actor_email: string | null;
  action: string;
  target_type: string | null;
  target_id: string | null;
  ip_address: string | null;
  metadata_json: string | null;
  created_at: string;
}

interface BlockedIpRow {
  ip: string;
  reason: string;
  created_by: string | null;
  created_at: string;
}

interface AdminOverviewData {
  stats: {
    users: number;
    activeSessions: number;
    workspaces: number;
    assets: number;
    openFindings: number;
    openIncidents: number;
    totalEvents: number;
    blockedIps: number;
  };
  system: {
    dbSizeBytes: number;
    rateLimiter: { activeBuckets: number; maxBuckets: number };
    sqliteJournalMode: string;
    dbEngine?: string;
  };
  users: AdminUserRow[];
  auditLogs: AdminAuditRow[];
  blockedIps: BlockedIpRow[];
}

interface AnalyticsData {
  range: "24h" | "7d" | "30d" | "90d";
  trackingToken: string | null;
  summary: {
    liveVisitors5m: number;
    todayVisitors: number;
    todayViews: number;
    weekVisitors: number;
    weekViews: number;
    monthVisitors: number;
    monthViews: number;
    rangeVisitors: number;
    rangeViews: number;
    avgDurationMs: number;
    bounceRatePct: number;
  };
  series: Array<{
    key: string;
    label: string;
    views: number;
    visitors: number;
    avgDurationMs: number;
  }>;
  topPages: Array<{
    path: string;
    views: number;
    uniqueVisitors: number;
    avgDurationMs: number;
    totalDurationMs: number;
    sharePct: number;
  }>;
  topReferrers: Array<{
    referrer: string;
    views: number;
    visitors: number;
    sharePct: number;
  }>;
  devices: Array<{ device: string; views: number; sharePct: number }>;
  browsers: Array<{ browser: string; views: number; sharePct: number }>;
}

interface LoadTestStageRow {
  concurrency: number;
  requests: number;
  successCount: number;
  rateLimitedCount: number;
  blockedCount?: number;
  errorCount: number;
  durationMs: number;
  rps: number;
  p50Ms: number;
  p95Ms: number;
  p99Ms: number;
  cacheHits: number;
  haltedByCircuitBreaker?: boolean;
}

interface LoadTestRunRow {
  id: string;
  source: "cloud_ramp" | "cli_runner";
  target_path: string;
  peak_concurrency: number;
  total_requests: number;
  success_count: number;
  rate_limited_count: number;
  blocked_count?: number;
  error_count: number;
  max_rps: number;
  estimated_users: number;
  p50_ms: number;
  p95_ms: number;
  p99_ms: number;
  cache_hit_ratio: number;
  status_note: string | null;
  stages_json: string | null;
  created_at: string;
}

type NavView =
  | "overview"
  | "audit"
  | "threats"
  | "analytics"
  | "capacity"
  | "connect"
  | "outbox"
  | "security"
  | "admin";

const VALID_VIEWS: ReadonlyArray<NavView> = [
  "overview",
  "audit",
  "threats",
  "analytics",
  "capacity",
  "connect",
  "outbox",
  "security",
  "admin",
];

function readRouteFromUrl(isPlatformAdmin: boolean): { view: NavView; assetId: string | null } {
  if (typeof window === "undefined") return { view: "overview", assetId: null };
  const sp = new URLSearchParams(window.location.search);
  const rawView = sp.get("view") as NavView | null;
  const view: NavView =
    rawView && VALID_VIEWS.includes(rawView) && (rawView !== "admin" || isPlatformAdmin)
      ? rawView
      : "overview";
  const assetId = sp.get("asset")?.trim() || null;
  return { view, assetId };
}

function buildDashboardUrl(view: NavView, assetId: string | null): string {
  const sp = new URLSearchParams();
  if (view !== "overview") sp.set("view", view);
  if (assetId) sp.set("asset", assetId);
  const qs = sp.toString();
  return qs ? `/?${qs}` : "/";
}

const SEVERITY_PILL: Record<string, string> = {
  critical: "bg-rose-500/20 text-rose-300 border-rose-500/40",
  high: "bg-orange-500/20 text-orange-300 border-orange-500/40",
  medium: "bg-amber-500/20 text-amber-300 border-amber-500/40",
  low: "bg-sky-500/20 text-sky-300 border-sky-500/40",
  info: "bg-slate-700/60 text-slate-300 border-slate-500/30",
};

function pluralize(count: number, singular: string, plural?: string): string {
  return `${count} ${count === 1 ? singular : (plural ?? `${singular}s`)}`;
}

function scoreColorHex(score: number): string {
  if (score >= 85) return "#10b981";
  if (score >= 60) return "#f59e0b";
  return "#f43f5e";
}

function scoreTextClass(score: number): string {
  if (score >= 85) return "text-emerald-400";
  if (score >= 60) return "text-amber-400";
  return "text-rose-400";
}

function scoreDotClass(score: number): string {
  if (score >= 85) return "bg-emerald-400";
  if (score >= 60) return "bg-amber-400";
  return "bg-rose-400";
}

function formatTime(iso: string | null): string {
  if (!iso) return "Never";
  try {
    return new Date(iso).toLocaleString();
  } catch {
    return iso;
  }
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatDuration(ms: number): string {
  const secs = Math.max(0, Math.round(ms / 1000));
  if (secs < 60) return `${secs}s`;
  const mins = Math.floor(secs / 60);
  const rem = secs % 60;
  if (mins < 60) return `${mins}m ${rem}s`;
  const hrs = Math.floor(mins / 60);
  return `${hrs}h ${mins % 60}m`;
}

function ScoreRing({ score }: { score: number }) {
  const radius = 28;
  const circumference = 2 * Math.PI * radius;
  const clamped = Math.max(0, Math.min(100, score));
  const offset = circumference - (clamped / 100) * circumference;

  return (
    <div className="relative w-16 h-16 shrink-0 flex items-center justify-center">
      <svg className="w-16 h-16 -rotate-90" viewBox="0 0 68 68" aria-hidden="true">
        <circle
          cx="34"
          cy="34"
          r={radius}
          fill="none"
          stroke="rgba(148,163,184,0.18)"
          strokeWidth="5"
        />
        <circle
          cx="34"
          cy="34"
          r={radius}
          fill="none"
          stroke={scoreColorHex(clamped)}
          strokeWidth="5"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={offset}
        />
      </svg>
      <span className={`absolute text-base font-bold tabular ${scoreTextClass(clamped)}`}>
        {clamped}
      </span>
    </div>
  );
}

export function SentinelDashboard({
  initialUser,
  onLoggedOut,
}: {
  initialUser: AuthUser;
  onLoggedOut: () => void;
}) {
  const [assets, setAssets] = useState<AssetSummary[]>([]);
  const [selectedAssetId, setSelectedAssetId] = useState<string | null>(null);
  const [assetDetail, setAssetDetail] = useState<{
    asset: AssetSummary;
    apiKeys: ApiKeyRow[];
    scanRuns?: ScanRunRow[];
    findings: FindingRow[];
    incidents: IncidentRow[];
    events: SecurityEventRow[];
  } | null>(null);
  const [outbox, setOutbox] = useState<OutboxRow[]>([]);
  const [activeView, setActiveView] = useState<NavView>("overview");

  const [sseStatus, setSseStatus] = useState<"connecting" | "live" | "reconnecting">("connecting");
  const [banner, setBanner] = useState<{ kind: "ok" | "err"; text: string } | null>(null);
  const [scanning, setScanning] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [simulating, setSimulating] = useState<string | null>(null);
  const [simulatorOpen, setSimulatorOpen] = useState(false);
  const [snippetTab, setSnippetTab] = useState<"nextjs" | "express" | "curl">("nextjs");
  const [newKeyName, setNewKeyName] = useState("");
  const [analyticsRange, setAnalyticsRange] = useState<"24h" | "7d" | "30d" | "90d">("30d");
  const [analyticsData, setAnalyticsData] = useState<AnalyticsData | null>(null);
  const [analyticsLoading, setAnalyticsLoading] = useState(false);
  const [simulatingTraffic, setSimulatingTraffic] = useState(false);
  const [loadTestRuns, setLoadTestRuns] = useState<LoadTestRunRow[]>([]);
  const [loadTestPath, setLoadTestPath] = useState("/");
  const [loadMaxConc, setLoadMaxConc] = useState<15 | 30 | 50>(30);
  const [runningLoadTest, setRunningLoadTest] = useState(false);
  const [cliRunnerTab, setCliRunnerTab] = useState<"node" | "k6">("node");
  const [cliVirtualUsers, setCliVirtualUsers] = useState<500 | 1000 | 2500 | 5000>(1000);

  // Filters & Incident Notes
  const [findingSearch, setFindingSearch] = useState("");
  const [findingSeverityFilter, setFindingSeverityFilter] = useState<string>("all");
  const [threatSearch, setThreatSearch] = useState("");
  const [incidentStatusFilter, setIncidentStatusFilter] = useState<string>("all");
  const [noteDrafts, setNoteDrafts] = useState<Record<string, string>>({});
  const [savingNoteId, setSavingNoteId] = useState<string | null>(null);

  // Asset Settings Editor state
  const [editName, setEditName] = useState("");
  const [editStack, setEditStack] = useState("Generic");
  const [editWebhook, setEditWebhook] = useState("");
  const [editScanInterval, setEditScanInterval] = useState<number>(0);
  const [editBfThreshold, setEditBfThreshold] = useState<number>(5);
  const [editBadgeEnabled, setEditBadgeEnabled] = useState(false);
  const [editShareReport, setEditShareReport] = useState(false);
  const [savingSettings, setSavingSettings] = useState(false);
  const [testingWebhook, setTestingWebhook] = useState(false);

  // Account Security state
  const [sessions, setSessions] = useState<SessionRow[]>([]);
  const [currentPw, setCurrentPw] = useState("");
  const [newPw, setNewPw] = useState("");
  const [changingPw, setChangingPw] = useState(false);

  // Team Members & Outbox Retry state
  const [members, setMembers] = useState<WorkspaceMemberRow[]>([]);
  const [inviteEmail, setInviteEmail] = useState("");
  const [inviteName, setInviteName] = useState("");
  const [invitePassword, setInvitePassword] = useState("");
  const [inviteRole, setInviteRole] = useState<"admin" | "viewer">("viewer");
  const [memberBusy, setMemberBusy] = useState(false);
  const [retryingAlertId, setRetryingAlertId] = useState<string | null>(null);

  // Platform Admin state
  const [adminData, setAdminData] = useState<AdminOverviewData | null>(null);
  const [adminUserSearch, setAdminUserSearch] = useState("");
  const [blockIpInput, setBlockIpInput] = useState("");
  const [blockReasonInput, setBlockReasonInput] = useState("");
  const [adminBusy, setAdminBusy] = useState(false);

  // Add Asset Modal & Mobile Drawer
  const [addModalOpen, setAddModalOpen] = useState(false);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const drawerRef = useRef<HTMLDialogElement>(null);

  const [newAssetName, setNewAssetName] = useState("");
  const [newAssetType, setNewAssetType] = useState<"website" | "api">("website");
  const [newAssetUrl, setNewAssetUrl] = useState("");
  const [newAssetStack, setNewAssetStack] = useState("Next.js");
  const [newAssetWebhook, setNewAssetWebhook] = useState("");
  const [creatingAsset, setCreatingAsset] = useState(false);

  const [revealedKey, setRevealedKey] = useState<string | null>(null);
  const [activeGuide, setActiveGuide] = useState<{
    guide: FixGuide;
    primarySnippet: { label: string; code: string };
  } | null>(null);
  const [guideStackTab, setGuideStackTab] = useState<string>("Generic");
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const sseRefreshTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const syncSettingsDraft = useCallback((asset: AssetSummary | undefined) => {
    if (!asset) return;
    setEditName(asset.name);
    setEditStack(asset.stack_type);
    setEditWebhook(asset.webhook_url ?? "");
    setEditScanInterval(asset.scan_interval_hours ?? 0);
    setEditBfThreshold(asset.brute_force_threshold ?? 5);
    setEditBadgeEnabled(Boolean(asset.badge_enabled));
    setEditShareReport(Boolean(asset.public_report_token));
  }, []);

  const loadAssets = useCallback(async () => {
    const res = await fetch("/api/assets");
    if (!res.ok) return;
    const data = await res.json();
    const list: AssetSummary[] = data.assets ?? [];
    setAssets(list);
    setSelectedAssetId((prev) => {
      if (prev && list.some((a) => a.id === prev)) return prev;
      return list[0]?.id ?? null;
    });
  }, []);

  const loadAssetDetail = useCallback(
    async (assetId: string) => {
      const res = await fetch(`/api/assets/${assetId}`);
      if (!res.ok) return;
      const data = await res.json();
      setAssetDetail(data);
      syncSettingsDraft(data.asset);
    },
    [syncSettingsDraft]
  );

  const loadOutbox = useCallback(async () => {
    const res = await fetch("/api/outbox");
    if (!res.ok) return;
    const data = await res.json();
    setOutbox(data.alerts ?? []);
  }, []);

  const loadSessions = useCallback(async () => {
    const res = await fetch("/api/account/sessions");
    if (!res.ok) return;
    const data = await res.json();
    setSessions(data.sessions ?? []);
  }, []);

  const loadMembers = useCallback(async () => {
    const res = await fetch("/api/workspace/members");
    if (!res.ok) return;
    const data = await res.json();
    setMembers(data.members ?? []);
  }, []);

  const loadAdminOverview = useCallback(async (query = "") => {
    if (!initialUser.isPlatformAdmin) return;
    const qs = query.trim() ? `?q=${encodeURIComponent(query.trim())}` : "";
    const res = await fetch(`/api/admin/overview${qs}`);
    if (!res.ok) return;
    const data = await res.json();
    setAdminData(data);
  }, [initialUser.isPlatformAdmin]);

  const refreshWorkspace = useCallback(
    async (assetId?: string | null) => {
      if (sseRefreshTimerRef.current) {
        clearTimeout(sseRefreshTimerRef.current);
        sseRefreshTimerRef.current = null;
      }
      await Promise.all([
        loadAssets(),
        loadOutbox(),
        assetId ? loadAssetDetail(assetId) : Promise.resolve(),
      ]);
    },
    [loadAssets, loadOutbox, loadAssetDetail]
  );

  const navigateTo = useCallback(
    (nextView: NavView, nextAssetId?: string | null) => {
      const resolvedView =
        nextView === "admin" && !initialUser.isPlatformAdmin ? "overview" : nextView;
      const resolvedAsset = nextAssetId !== undefined ? nextAssetId : selectedAssetId;

      setMobileNavOpen(false);
      setAddModalOpen(false);
      setActiveGuide(null);

      if (
        resolvedView === activeView &&
        resolvedAsset === selectedAssetId &&
        typeof window !== "undefined" &&
        !window.history.state?.modal
      ) {
        return;
      }

      setActiveView(resolvedView);
      if (nextAssetId !== undefined) {
        setSelectedAssetId(nextAssetId);
      }

      if (typeof window !== "undefined") {
        const nextUrl = buildDashboardUrl(resolvedView, resolvedAsset);
        window.history.pushState({ view: resolvedView, assetId: resolvedAsset }, "", nextUrl);
      }
    },
    [activeView, selectedAssetId, initialUser.isPlatformAdmin]
  );

  // Sync URL query params and support browser Back / Forward across tabs, assets, and modals
  useEffect(() => {
    let active = true;
    const initial = readRouteFromUrl(initialUser.isPlatformAdmin);
    window.history.replaceState(
      { view: initial.view, assetId: initial.assetId },
      "",
      buildDashboardUrl(initial.view, initial.assetId)
    );
    queueMicrotask(() => {
      if (!active) return;
      if (initial.view !== "overview") setActiveView(initial.view);
      if (initial.assetId) setSelectedAssetId(initial.assetId);
    });

    const onPopState = (event: PopStateEvent) => {
      const state = event.state as
        | { view?: NavView; assetId?: string | null; modal?: "add" | "guide" }
        | null;
      const fallback = readRouteFromUrl(initialUser.isPlatformAdmin);
      const nextView =
        state?.view &&
        VALID_VIEWS.includes(state.view) &&
        (state.view !== "admin" || initialUser.isPlatformAdmin)
          ? state.view
          : fallback.view;
      const nextAsset = state && "assetId" in state ? (state.assetId ?? null) : fallback.assetId;

      setActiveView(nextView);
      if (nextAsset !== undefined) {
        setSelectedAssetId(nextAsset);
      }
      setMobileNavOpen(false);
      if (state?.modal !== "add") setAddModalOpen(false);
      if (state?.modal !== "guide") setActiveGuide(null);
    };

    window.addEventListener("popstate", onPopState);
    return () => {
      active = false;
      window.removeEventListener("popstate", onPopState);
    };
  }, [initialUser.isPlatformAdmin]);

  useEffect(() => {
    let cancelled = false;
    async function init() {
      const [assetsRes, outboxRes] = await Promise.all([
        fetch("/api/assets"),
        fetch("/api/outbox"),
      ]);
      if (cancelled) return;
      if (assetsRes.ok) {
        const data = await assetsRes.json();
        const list: AssetSummary[] = data.assets ?? [];
        setAssets(list);
        setSelectedAssetId((prev) => {
          const resolved =
            prev && list.some((a) => a.id === prev) ? prev : (list[0]?.id ?? null);
          if (typeof window !== "undefined") {
            const cur = readRouteFromUrl(initialUser.isPlatformAdmin);
            window.history.replaceState(
              { view: cur.view, assetId: resolved, modal: window.history.state?.modal },
              "",
              buildDashboardUrl(cur.view, resolved)
            );
          }
          return resolved;
        });
      }
      if (outboxRes.ok) {
        const data = await outboxRes.json();
        setOutbox(data.alerts ?? []);
      }
    }
    void init();
    return () => {
      cancelled = true;
    };
  }, [initialUser.isPlatformAdmin]);

  useEffect(() => {
    if (!selectedAssetId) return;
    let cancelled = false;
    async function fetchDetail(id: string) {
      const res = await fetch(`/api/assets/${id}`);
      if (!res.ok || cancelled) return;
      const data = await res.json();
      setAssetDetail(data);
      syncSettingsDraft(data.asset);
    }
    void fetchDetail(selectedAssetId);
    return () => {
      cancelled = true;
    };
  }, [selectedAssetId, syncSettingsDraft]);

  useEffect(() => {
    if (activeView === "connect") {
      let cancelled = false;
      fetch("/api/workspace/members")
        .then((r) => (r.ok ? r.json() : null))
        .then((d) => {
          if (!cancelled && d) setMembers(d.members ?? []);
        })
        .catch(() => {});
      return () => {
        cancelled = true;
      };
    }
    if (activeView === "security") {
      let cancelled = false;
      fetch("/api/account/sessions")
        .then((r) => (r.ok ? r.json() : null))
        .then((d) => {
          if (!cancelled && d) setSessions(d.sessions ?? []);
        })
        .catch(() => {});
      return () => {
        cancelled = true;
      };
    }
    if (activeView === "analytics" && selectedAssetId) {
      let cancelled = false;
      queueMicrotask(() => {
        if (!cancelled) setAnalyticsLoading(true);
      });
      fetch(`/api/assets/${selectedAssetId}/analytics?range=${analyticsRange}`)
        .then((r) => (r.ok ? r.json() : null))
        .then((d) => {
          if (!cancelled && d) setAnalyticsData(d as AnalyticsData);
        })
        .catch(() => {})
        .finally(() => {
          if (!cancelled) setAnalyticsLoading(false);
        });
      return () => {
        cancelled = true;
      };
    }
    if (activeView === "capacity" && selectedAssetId) {
      let cancelled = false;
      fetch(`/api/assets/${selectedAssetId}/load-test`)
        .then((r) => (r.ok ? r.json() : null))
        .then((d) => {
          if (!cancelled && d) setLoadTestRuns((d.runs ?? []) as LoadTestRunRow[]);
        })
        .catch(() => {});
      return () => {
        cancelled = true;
      };
    }
    if (activeView === "admin" && initialUser.isPlatformAdmin) {
      let cancelled = false;
      const qs = adminUserSearch.trim() ? `?q=${encodeURIComponent(adminUserSearch.trim())}` : "";
      fetch(`/api/admin/overview${qs}`)
        .then((r) => (r.ok ? r.json() : null))
        .then((d) => {
          if (!cancelled && d) setAdminData(d);
        })
        .catch(() => {});
      return () => {
        cancelled = true;
      };
    }
  }, [activeView, selectedAssetId, analyticsRange, initialUser.isPlatformAdmin, adminUserSearch]);

  // Mobile navigation drawer <dialog> sync
  useEffect(() => {
    const drawer = drawerRef.current;
    if (!drawer) return;
    if (mobileNavOpen && !drawer.open) {
      drawer.showModal();
    } else if (!mobileNavOpen && drawer.open) {
      drawer.close();
    }
  }, [mobileNavOpen]);

  useEffect(() => {
    const drawer = drawerRef.current;
    if (!drawer) return;
    const onClose = () => {
      drawer.returnValue = "";
      setMobileNavOpen(false);
    };
    drawer.addEventListener("close", onClose);
    return () => drawer.removeEventListener("close", onClose);
  }, []);

  // Live SSE Subscription with 250ms trailing debounce
  useEffect(() => {
    let es: EventSource | null = null;
    let retryTimer: ReturnType<typeof setTimeout> | null = null;
    let closed = false;

    const scheduleRefresh = () => {
      if (closed) return;
      if (sseRefreshTimerRef.current) {
        clearTimeout(sseRefreshTimerRef.current);
      }
      sseRefreshTimerRef.current = setTimeout(() => {
        sseRefreshTimerRef.current = null;
        void loadAssets();
        void loadOutbox();
        if (selectedAssetId) {
          void loadAssetDetail(selectedAssetId);
        }
      }, 250);
    };

    const connect = () => {
      if (closed) return;
      es = new EventSource("/api/stream");

      es.addEventListener("connected", () => {
        setSseStatus("live");
      });

      es.addEventListener("event", scheduleRefresh);
      es.addEventListener("incident", scheduleRefresh);
      es.addEventListener("scan", scheduleRefresh);

      es.onerror = () => {
        setSseStatus("reconnecting");
        es?.close();
        if (!closed) {
          retryTimer = setTimeout(() => {
            setSseStatus("connecting");
            connect();
          }, 3000);
        }
      };
    };

    connect();
    return () => {
      closed = true;
      if (retryTimer) clearTimeout(retryTimer);
      if (sseRefreshTimerRef.current) {
        clearTimeout(sseRefreshTimerRef.current);
        sseRefreshTimerRef.current = null;
      }
      es?.close();
    };
  }, [loadAssets, loadOutbox, loadAssetDetail, selectedAssetId]);

  const currentAsset = selectedAssetId ? assetDetail?.asset : undefined;

  const severityCounts = useMemo(() => {
    const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    for (const f of assetDetail?.findings ?? []) {
      if (f.status === "open") {
        counts[f.severity] = (counts[f.severity] ?? 0) + 1;
      }
    }
    for (const inc of assetDetail?.incidents ?? []) {
      if (inc.status === "open" || inc.status === "investigating") {
        counts[inc.severity] = (counts[inc.severity] ?? 0) + 1;
      }
    }
    return counts;
  }, [assetDetail?.findings, assetDetail?.incidents]);

  const filteredFindings = useMemo(() => {
    const list = assetDetail?.findings ?? [];
    const q = findingSearch.trim().toLowerCase();
    return list.filter((f) => {
      if (findingSeverityFilter !== "all" && f.severity !== findingSeverityFilter) return false;
      if (!q) return true;
      return (
        f.title.toLowerCase().includes(q) ||
        f.category.toLowerCase().includes(q) ||
        f.evidence.toLowerCase().includes(q)
      );
    });
  }, [assetDetail?.findings, findingSearch, findingSeverityFilter]);

  const filteredIncidents = useMemo(() => {
    const list = assetDetail?.incidents ?? [];
    const q = threatSearch.trim().toLowerCase();
    return list.filter((inc) => {
      if (incidentStatusFilter !== "all" && inc.status !== incidentStatusFilter) return false;
      if (!q) return true;
      return (
        inc.title.toLowerCase().includes(q) ||
        inc.summary.toLowerCase().includes(q) ||
        (inc.source_ip ?? "").toLowerCase().includes(q)
      );
    });
  }, [assetDetail?.incidents, threatSearch, incidentStatusFilter]);

  const filteredEvents = useMemo(() => {
    const list = assetDetail?.events ?? [];
    const q = threatSearch.trim().toLowerCase();
    if (!q) return list;
    return list.filter(
      (ev) =>
        ev.event_type.toLowerCase().includes(q) ||
        (ev.path ?? "").toLowerCase().includes(q) ||
        (ev.source_ip ?? "").toLowerCase().includes(q)
    );
  }, [assetDetail?.events, threatSearch]);

  function openAddModal() {
    setMobileNavOpen(false);
    setAddModalOpen(true);
    if (typeof window !== "undefined" && window.history.state?.modal !== "add") {
      window.history.pushState(
        { view: activeView, assetId: selectedAssetId, modal: "add" },
        "",
        buildDashboardUrl(activeView, selectedAssetId)
      );
    }
  }

  function closeAddModal() {
    setAddModalOpen(false);
    if (typeof window !== "undefined" && window.history.state?.modal === "add") {
      window.history.back();
    }
  }

  function openFixGuide(fg: { guide: FixGuide; primarySnippet: { label: string; code: string } }) {
    const preferred = currentAsset?.stack_type ?? "Generic";
    const available = Object.keys(fg.guide.snippets);
    setGuideStackTab(available.includes(preferred) ? preferred : (available[0] ?? "Generic"));
    setActiveGuide(fg);
    if (typeof window !== "undefined" && window.history.state?.modal !== "guide") {
      window.history.pushState(
        { view: activeView, assetId: selectedAssetId, modal: "guide" },
        "",
        buildDashboardUrl(activeView, selectedAssetId)
      );
    }
  }

  function closeFixGuide() {
    setActiveGuide(null);
    if (typeof window !== "undefined" && window.history.state?.modal === "guide") {
      window.history.back();
    }
  }

  function copyText(text: string, id: string) {
    navigator.clipboard?.writeText(text).catch(() => {});
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1800);
  }

  async function handleCreateAsset(e: React.FormEvent) {
    e.preventDefault();
    setCreatingAsset(true);
    setBanner(null);
    try {
      const res = await fetch("/api/assets", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          name: newAssetName,
          assetType: newAssetType,
          baseUrl: newAssetUrl,
          stackType: newAssetStack,
          webhookUrl: newAssetWebhook,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setBanner({ kind: "err", text: data.error || "Could not create asset." });
        return;
      }
      setAddModalOpen(false);
      setNewAssetName("");
      setNewAssetUrl("");
      setNewAssetWebhook("");
      setRevealedKey(data.initialApiKey?.rawKey ?? null);
      setBanner({
        kind: "ok",
        text: `Connected "${data.asset.name}". Copy your initial API key from the API & Settings view or banner below.`,
      });
      await loadAssets();
      setSelectedAssetId(data.asset.id);
      if (typeof window !== "undefined") {
        window.history.replaceState(
          { view: activeView, assetId: data.asset.id },
          "",
          buildDashboardUrl(activeView, data.asset.id)
        );
      }
    } finally {
      setCreatingAsset(false);
    }
  }

  async function handleSaveSettings(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedAssetId) return;
    setSavingSettings(true);
    setBanner(null);
    try {
      const res = await fetch(`/api/assets/${selectedAssetId}`, {
        method: "PATCH",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          name: editName,
          stackType: editStack,
          webhookUrl: editWebhook.trim() || null,
          scanIntervalHours: editScanInterval,
          bruteForceThreshold: editBfThreshold,
          badgeEnabled: editBadgeEnabled,
          shareReport: editShareReport,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setBanner({ kind: "err", text: data.error || "Failed to update settings." });
        return;
      }
      setBanner({ kind: "ok", text: "Asset settings, webhooks & sharing preferences saved." });
      await refreshWorkspace(selectedAssetId);
    } finally {
      setSavingSettings(false);
    }
  }

  async function handleTestWebhook() {
    if (!selectedAssetId) return;
    setTestingWebhook(true);
    setBanner(null);
    try {
      const res = await fetch(`/api/assets/${selectedAssetId}/test-webhook`, {
        method: "POST",
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setBanner({ kind: "err", text: data.error || "Test webhook delivery failed." });
        return;
      }
      setBanner({ kind: "ok", text: "Test webhook delivered and recorded in Alert Outbox." });
      await loadOutbox();
    } finally {
      setTestingWebhook(false);
    }
  }

  async function handleRunScan() {
    if (!selectedAssetId) return;
    setScanning(true);
    setBanner(null);
    try {
      const res = await fetch(`/api/assets/${selectedAssetId}/scan`, { method: "POST" });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setBanner({ kind: "err", text: data.error || "External scan failed." });
        return;
      }
      setBanner({
        kind: "ok",
        text: `Multi-page audit complete — Score ${data.score}/100 across ${pluralize(Number(data.checksSummary?.pagesAudited ?? 1), "page")} (${pluralize(data.findingsCount, "active posture issue")}).`,
      });
      await refreshWorkspace(selectedAssetId);
    } finally {
      setScanning(false);
    }
  }

  async function handleVerifyDomain() {
    if (!selectedAssetId) return;
    setVerifying(true);
    setBanner(null);
    try {
      const res = await fetch(`/api/assets/${selectedAssetId}/verify`, { method: "POST" });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setBanner({ kind: "err", text: data.error || "Domain verification failed." });
        return;
      }
      setBanner({
        kind: "ok",
        text: `Owner verified via ${data.method}. Full multi-page audit & exposure probes unlocked.`,
      });
      await refreshWorkspace(selectedAssetId);
    } finally {
      setVerifying(false);
    }
  }

  async function handleSimulate(scenario: string) {
    if (!selectedAssetId) return;
    setSimulating(scenario);
    setBanner(null);
    try {
      const res = await fetch(`/api/assets/${selectedAssetId}/simulate`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ scenario }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setBanner({ kind: "err", text: data.error || "Simulation failed." });
        return;
      }
      setBanner({
        kind: "ok",
        text: `Simulated "${scenario}" (${pluralize(data.accepted, "event")}) → live alerts updated.`,
      });
      await refreshWorkspace(selectedAssetId);
    } finally {
      setSimulating(null);
    }
  }

  async function handleFindingStatus(findingId: string, status: "open" | "resolved" | "ignored") {
    const res = await fetch(`/api/findings/${findingId}`, {
      method: "PATCH",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ status }),
    });
    if (res.ok && selectedAssetId) {
      await refreshWorkspace(selectedAssetId);
    }
  }

  async function handleIncidentStatus(
    incidentId: string,
    status: "open" | "investigating" | "resolved" | "ignored"
  ) {
    const res = await fetch(`/api/incidents/${incidentId}`, {
      method: "PATCH",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ status }),
    });
    if (res.ok && selectedAssetId) {
      await refreshWorkspace(selectedAssetId);
    }
  }

  async function handleSaveIncidentNote(incidentId: string) {
    setSavingNoteId(incidentId);
    try {
      const notes = noteDrafts[incidentId] ?? "";
      const res = await fetch(`/api/incidents/${incidentId}`, {
        method: "PATCH",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ notes }),
      });
      if (res.ok && selectedAssetId) {
        setBanner({ kind: "ok", text: "Investigation note saved." });
        await refreshWorkspace(selectedAssetId);
      }
    } finally {
      setSavingNoteId(null);
    }
  }

  async function handleCreateKey(e?: React.FormEvent) {
    e?.preventDefault();
    if (!selectedAssetId) return;
    const label = newKeyName.trim() || `Backend Key ${new Date().toLocaleTimeString()}`;
    const res = await fetch(`/api/assets/${selectedAssetId}/keys`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ name: label }),
    });
    const data = await res.json().catch(() => ({}));
    if (res.ok && data.apiKey?.rawKey) {
      setRevealedKey(data.apiKey.rawKey);
      setNewKeyName("");
      setBanner({ kind: "ok", text: `Generated API key "${label}" (tw_live_...). Copy it now.` });
      await loadAssetDetail(selectedAssetId);
    }
  }

  async function handleSimulateTraffic() {
    if (!selectedAssetId) return;
    setSimulatingTraffic(true);
    setBanner(null);
    try {
      const res = await fetch(`/api/assets/${selectedAssetId}/analytics/simulate`, {
        method: "POST",
      });
      if (!res.ok) {
        setBanner({ kind: "err", text: "Failed to simulate sample visitor traffic." });
        return;
      }
      const nextRes = await fetch(
        `/api/assets/${selectedAssetId}/analytics?range=${analyticsRange}`
      );
      if (nextRes.ok) {
        setAnalyticsData(await nextRes.json());
      }
      setBanner({
        kind: "ok",
        text: "Generated 18 sample visits across Today, 7d & 30d so you can preview traffic & time spent.",
      });
    } finally {
      setSimulatingTraffic(false);
    }
  }

  async function handleRunLoadTest(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedAssetId) return;
    setRunningLoadTest(true);
    setBanner(null);
    try {
      const res = await fetch(`/api/assets/${selectedAssetId}/load-test`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ path: loadTestPath.trim() || "/", maxConcurrency: loadMaxConc }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setBanner({ kind: "err", text: data.error || "Capacity test could not run." });
        return;
      }
      setBanner({
        kind: "ok",
        text: `Capacity check finished: ~${Number(data.summary?.estimatedUsers ?? 0).toLocaleString()} est. active users (${data.summary?.maxRps ?? 0} req/s, p95 ${data.summary?.p95Ms ?? 0}ms).`,
      });
      const listRes = await fetch(`/api/assets/${selectedAssetId}/load-test`);
      if (listRes.ok) {
        const listData = await listRes.json();
        setLoadTestRuns((listData.runs ?? []) as LoadTestRunRow[]);
      }
    } finally {
      setRunningLoadTest(false);
    }
  }

  async function handleRevokeKey(keyId: string) {
    if (!selectedAssetId) return;
    const res = await fetch(`/api/assets/${selectedAssetId}/keys`, {
      method: "DELETE",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ keyId }),
    });
    if (res.ok) {
      await loadAssetDetail(selectedAssetId);
    }
  }

  async function handleDeleteAsset() {
    if (!selectedAssetId) return;
    const res = await fetch(`/api/assets/${selectedAssetId}`, { method: "DELETE" });
    if (res.ok) {
      setSelectedAssetId(null);
      setAssetDetail(null);
      if (typeof window !== "undefined") {
        window.history.replaceState(
          { view: activeView, assetId: null },
          "",
          buildDashboardUrl(activeView, null)
        );
      }
      await loadAssets();
    }
  }

  async function handleChangePassword(e: React.FormEvent) {
    e.preventDefault();
    setChangingPw(true);
    setBanner(null);
    try {
      const res = await fetch("/api/account/password", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ currentPassword: currentPw, newPassword: newPw }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setBanner({ kind: "err", text: data.error || "Password update failed." });
        return;
      }
      setCurrentPw("");
      setNewPw("");
      setBanner({
        kind: "ok",
        text: "Password updated and all other active sessions were signed out.",
      });
      await loadSessions();
    } finally {
      setChangingPw(false);
    }
  }

  async function handleRevokeSession(payload: { sessionId?: string; revokeOthers?: boolean }) {
    const res = await fetch("/api/account/sessions", {
      method: "DELETE",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(payload),
    });
    if (res.ok) {
      setBanner({ kind: "ok", text: "Session(s) revoked." });
      await loadSessions();
    }
  }

  async function handleAdminUserAction(
    userId: string,
    action: "suspend" | "unsuspend" | "unlock" | "revoke_sessions" | "promote_admin" | "demote_admin"
  ) {
    setAdminBusy(true);
    setBanner(null);
    try {
      const res = await fetch(`/api/admin/users/${userId}`, {
        method: "PATCH",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ action }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setBanner({ kind: "err", text: data.error || "Admin action failed." });
        return;
      }
      setBanner({ kind: "ok", text: `Admin action "${action}" applied.` });
      await loadAdminOverview(adminUserSearch);
    } finally {
      setAdminBusy(false);
    }
  }

  async function handleBlockIp(e: React.FormEvent) {
    e.preventDefault();
    setAdminBusy(true);
    setBanner(null);
    try {
      const res = await fetch("/api/admin/blocked-ips", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          ip: blockIpInput,
          reason: blockReasonInput || "Blocked by platform admin",
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setBanner({ kind: "err", text: data.error || "Failed to block IP." });
        return;
      }
      setBlockIpInput("");
      setBlockReasonInput("");
      setBanner({ kind: "ok", text: `IP ${data.ip} added to blocklist.` });
      await loadAdminOverview(adminUserSearch);
    } finally {
      setAdminBusy(false);
    }
  }

  async function handleUnblockIp(ip: string) {
    const res = await fetch("/api/admin/blocked-ips", {
      method: "DELETE",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ ip }),
    });
    if (res.ok) {
      setBanner({ kind: "ok", text: `IP ${ip} removed from blocklist.` });
      await loadAdminOverview(adminUserSearch);
    }
  }

  async function handleRetryWebhook(alertId: string) {
    setRetryingAlertId(alertId);
    setBanner(null);
    try {
      const res = await fetch("/api/outbox", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ alertId }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setBanner({ kind: "err", text: data.error || "Webhook retry failed." });
      } else {
        setBanner({ kind: "ok", text: "Webhook delivery retried successfully." });
      }
      await loadOutbox();
    } finally {
      setRetryingAlertId(null);
    }
  }

  async function handleAddMember(e: React.FormEvent) {
    e.preventDefault();
    setMemberBusy(true);
    setBanner(null);
    try {
      const res = await fetch("/api/workspace/members", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          email: inviteEmail,
          name: inviteName || undefined,
          password: invitePassword || undefined,
          role: inviteRole,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setBanner({ kind: "err", text: data.error || "Failed to add workspace member." });
        return;
      }
      setInviteEmail("");
      setInviteName("");
      setInvitePassword("");
      setInviteRole("viewer");
      setBanner({ kind: "ok", text: "Workspace member added." });
      await loadMembers();
    } finally {
      setMemberBusy(false);
    }
  }

  async function handleUpdateMemberRole(userId: string, role: "admin" | "viewer") {
    setMemberBusy(true);
    setBanner(null);
    try {
      const res = await fetch("/api/workspace/members", {
        method: "PATCH",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ userId, role }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setBanner({ kind: "err", text: data.error || "Failed to update role." });
        return;
      }
      setBanner({ kind: "ok", text: "Member role updated." });
      await loadMembers();
    } finally {
      setMemberBusy(false);
    }
  }

  async function handleRemoveMember(userId: string) {
    setMemberBusy(true);
    setBanner(null);
    try {
      const res = await fetch("/api/workspace/members", {
        method: "DELETE",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ userId }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setBanner({ kind: "err", text: data.error || "Failed to remove member." });
        return;
      }
      setBanner({ kind: "ok", text: "Member removed from workspace." });
      await loadMembers();
    } finally {
      setMemberBusy(false);
    }
  }

  async function handleLogout() {
    await fetch("/api/auth/logout", { method: "POST" });
    if (typeof window !== "undefined") {
      window.history.replaceState(null, "", "/");
    }
    onLoggedOut();
  }

  const origin = typeof window !== "undefined" ? window.location.origin : "http://localhost:3000";
  const verifyTokenHint =
    assets.find((a) => a.id === selectedAssetId)?.verify_token ?? "YOUR_VERIFY_TOKEN";

  const nextjsMiddlewareSnippet = `// TraceWard Fail-Open SDK + Price Tampering & IDOR Guard (Next.js)
// 1) Keep TRACEWARD_API_KEY in .env (server-only)
// 2) Add header "X-TraceWard-Verify: ${verifyTokenHint}" OR meta tag to auto-verify domain ownership
export async function reportSecurityEvent(event) {
  try {
    await fetch("${origin}/api/v1/ingest", {
      method: "POST",
      headers: { "content-type": "application/json", "x-api-key": process.env.TRACEWARD_API_KEY },
      body: JSON.stringify(event),
      signal: AbortSignal.timeout(1500),
    });
  } catch { /* Fail-open: never block users */ }
}

// Guard against browser price/quantity tampering in /api/checkout
export async function verifyCheckoutAmount(clientAmount, serverAmount, actor, sourceIp) {
  if (typeof clientAmount === "number" && Math.abs(clientAmount - serverAmount) > 0.001) {
    await reportSecurityEvent({
      eventType: "security.price_tampering",
      sourceIp, actor, path: "/api/checkout", method: "POST", statusCode: 403,
      metadata: { clientAmount, serverAmount },
    });
    throw new Error("Checkout price mismatch rejected");
  }
}

// Guard against cross-account IDOR access
export async function guardOwnership(recordOwnerId, sessionUserId, path, sourceIp) {
  if (recordOwnerId !== sessionUserId) {
    await reportSecurityEvent({
      eventType: "security.idor_attempt",
      sourceIp, actor: sessionUserId, path, method: "GET", statusCode: 403,
    });
    throw new Error("Forbidden resource access");
  }
}`;

  const expressMiddlewareSnippet = `// Express Middleware: Auto-Verify + Catch SQLi/XSS, 5xx Spikes, IDOR & Role Tampering
const FORBIDDEN_FIELDS = ["role", "isAdmin", "is_platform_admin", "balance", "credits", "price"];
app.use((req, res, next) => {
  res.setHeader("X-TraceWard-Verify", "${verifyTokenHint}");
  if (req.body && FORBIDDEN_FIELDS.some((k) => k in req.body)) {
    fetch("${origin}/api/v1/ingest", {
      method: "POST",
      headers: { "content-type": "application/json", "x-api-key": process.env.TRACEWARD_API_KEY },
      body: JSON.stringify({ eventType: "security.mass_assignment", sourceIp: req.ip, path: req.path, method: req.method, statusCode: 403 }),
      signal: AbortSignal.timeout(1500),
    }).catch(() => {});
    return res.status(403).json({ error: "Protected fields cannot be set from browser" });
  }
  res.on("finish", () => {
    const isProbe = /(\\bunion\\b|\\bselect\\b|<script|\\.\\.\\/)/i.test(req.originalUrl + JSON.stringify(req.query || {}));
    if (!isProbe && res.statusCode < 500 && res.statusCode !== 401 && res.statusCode !== 403 && res.statusCode !== 404) return;
    fetch("${origin}/api/v1/ingest", {
      method: "POST",
      headers: { "content-type": "application/json", "x-api-key": process.env.TRACEWARD_API_KEY },
      body: JSON.stringify({
        eventType: isProbe ? "http.suspicious_request" : res.statusCode === 401 ? "auth.login_failed" : "http.request",
        sourceIp: req.ip, path: req.path, method: req.method, statusCode: res.statusCode,
      }),
      signal: AbortSignal.timeout(1500),
    }).catch(() => {});
  });
  next();
});`;

  const curlSnippet = `curl -X POST "${origin}/api/v1/ingest" \\
  -H "Content-Type: application/json" \\
  -H "x-api-key: YOUR_TW_LIVE_KEY" \\
  -d '{"eventType":"auth.login_failed","sourceIp":"198.51.100.10","path":"/login","method":"POST","statusCode":401,"actor":"user@example.com"}'`;

  const trackerTokenHint =
    assetDetail?.asset?.tracking_token ?? currentAsset?.tracking_token ?? "tw_trk_YOUR_SITE_KEY";
  const trackerScriptTag = `<script src="${origin}/api/v1/track.js" data-key="${trackerTokenHint}" defer></script>`;

  const activeSnippet =
    snippetTab === "nextjs"
      ? nextjsMiddlewareSnippet
      : snippetTab === "express"
        ? expressMiddlewareSnippet
        : curlSnippet;

  const targetTestUrl = `${(currentAsset?.base_url ?? "https://yoursite.com").replace(/\/+$/, "")}${loadTestPath.startsWith("/") ? loadTestPath : `/${loadTestPath}`}`;

  const nodeLoadRunnerSnippet = `// TraceWard High-Scale Local Capacity Runner (${cliVirtualUsers} virtual users, 0 dependencies)
// Save as loadcheck.mjs and run: TRACEWARD_API_KEY="tw_live_..." node loadcheck.mjs
const TARGET = "${targetTestUrl}";
const REPORT_URL = "${origin}/api/v1/benchmark";
const CONCURRENCY = ${cliVirtualUsers};
const TOTAL_REQUESTS = ${cliVirtualUsers * 4};
const API_KEY = process.env.TRACEWARD_API_KEY || "";

let cursor = 0, ok = 0, rl = 0, waf = 0, err = 0;
const lat = [];
const t0 = performance.now();

await Promise.all(Array.from({ length: Math.min(CONCURRENCY, 500) }, async () => {
  while (true) {
    if (cursor++ >= TOTAL_REQUESTS) break;
    const s = performance.now();
    try {
      const r = await fetch(TARGET, { signal: AbortSignal.timeout(8000) });
      lat.push(Math.round(performance.now() - s));
      if (r.status === 429) rl++;
      else if (r.status === 401 || r.status === 403) waf++;
      else if (r.ok || r.status < 400) ok++;
      else err++;
    } catch { lat.push(Math.round(performance.now() - s)); err++; }
  }
}));

lat.sort((a, b) => a - b);
const p = (q) => lat[Math.min(lat.length - 1, Math.floor((q / 100) * lat.length))] || 0;
const rps = Math.max(1, Math.round((TOTAL_REQUESTS / Math.max(1, performance.now() - t0)) * 1000));
const payload = { targetPath: "${loadTestPath.startsWith("/") ? loadTestPath : `/${loadTestPath}`}", peakConcurrency: CONCURRENCY, totalRequests: TOTAL_REQUESTS, successCount: ok, rateLimitedCount: rl, blockedCount: waf, errorCount: err, maxRps: rps, p50Ms: p(50), p95Ms: p(95), p99Ms: p(99) };
console.log("Capacity Report:", payload);
if (API_KEY) {
  const up = await fetch(REPORT_URL, { method: "POST", headers: { "content-type": "application/json", "x-api-key": API_KEY }, body: JSON.stringify(payload) });
  console.log("Synced to TraceWard:", up.status);
}`;

  const k6LoadRunnerSnippet = `// k6 High-Scale Script (${cliVirtualUsers} VUs) — run: k6 run load.js
import http from "k6/http";
import { check } from "k6";
export const options = {
  stages: [
    { duration: "15s", target: ${Math.round(cliVirtualUsers * 0.25)} },
    { duration: "30s", target: ${cliVirtualUsers} },
    { duration: "10s", target: 0 },
  ],
};
export default function () {
  const res = http.get("${targetTestUrl}");
  check(res, { "status < 400": (r) => r.status < 400 });
}`;

  const activeLoadSnippet = cliRunnerTab === "node" ? nodeLoadRunnerSnippet : k6LoadRunnerSnippet;

  const assetListSummary = assets.find((a) => a.id === selectedAssetId);
  const openFindingsCount =
    assetDetail?.findings.filter((f) => f.status === "open").length ??
    assetListSummary?.open_findings ??
    0;
  const openIncidentsCount =
    assetDetail?.incidents.filter(
      (i) => i.status === "open" || i.status === "investigating"
    ).length ??
    assetListSummary?.open_incidents ??
    0;
  const totalEventsCount =
    assetDetail?.events.length ?? assetListSummary?.total_events ?? 0;

  const navItems: Array<{
    id: NavView;
    label: string;
    icon: typeof LayoutDashboard;
    iconColor: string;
    count?: number;
  }> = [
    { id: "overview", label: "Overview", icon: LayoutDashboard, iconColor: "text-sky-400" },
    {
      id: "audit",
      label: "Posture Audit",
      icon: ShieldAlert,
      iconColor: "text-amber-400",
      count: openFindingsCount,
    },
    {
      id: "threats",
      label: "Live Threats",
      icon: Activity,
      iconColor: "text-rose-400",
      count: openIncidentsCount,
    },
    { id: "analytics", label: "Traffic & Behavior", icon: BarChart3, iconColor: "text-teal-400" },
    { id: "capacity", label: "Capacity & Load", icon: Gauge, iconColor: "text-cyan-400" },
    { id: "connect", label: "API & Settings", icon: Code2, iconColor: "text-indigo-400" },
    {
      id: "outbox",
      label: "Alert Outbox",
      icon: Bell,
      iconColor: "text-emerald-400",
      count: outbox.length,
    },
    { id: "security", label: "Account Security", icon: Lock, iconColor: "text-cyan-400" },
    ...(initialUser.isPlatformAdmin
      ? [
          {
            id: "admin" as NavView,
            label: "Platform Admin",
            icon: Database,
            iconColor: "text-violet-400",
          },
        ]
      : []),
  ];

  const activeViewLabel = navItems.find((n) => n.id === activeView)?.label ?? "Overview";

  const renderSidebarBody = (isMobile: boolean) => (
    <div className="flex flex-col h-full">
      {/* Brand Header */}
      <div className="h-14 px-4 border-b border-slate-400/15 flex items-center justify-between gap-2 shrink-0 bg-[#0b1120]">
        <div className="flex items-center gap-2.5 min-w-0">
          <BrandLogo size={28} />
          <div className="min-w-0">
            <div className="text-xs font-bold text-white truncate tracking-tight">TraceWard</div>
            <div className="text-[11px] text-sky-300/80 truncate">{initialUser.workspaceName}</div>
          </div>
        </div>
        {isMobile && (
          <button
            type="button"
            autoFocus
            onClick={() => setMobileNavOpen(false)}
            aria-label="Close navigation menu"
            className="p-1.5 rounded-md text-slate-400 hover:text-white hover:bg-white/[0.06] cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        )}
      </div>

      <div className="flex-1 overflow-y-auto px-3 py-4 space-y-6">
        {/* Section Navigation */}
        <nav aria-label="Workspace sections" className="space-y-1">
          <div className="px-2 pb-1.5 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
            Console
          </div>
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = activeView === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => navigateTo(item.id)}
                className={`w-full flex items-center justify-between gap-2 px-2.5 py-2 rounded-lg text-xs transition cursor-pointer ${
                  active
                    ? "bg-gradient-to-r from-blue-600/25 to-indigo-600/15 text-white border border-blue-400/35 font-medium shadow-sm"
                    : "text-slate-300 border border-transparent hover:text-white hover:bg-white/[0.05]"
                }`}
              >
                <span className="flex items-center gap-2.5 min-w-0">
                  <Icon className={`w-4 h-4 shrink-0 ${item.iconColor}`} />
                  <span className="truncate">{item.label}</span>
                </span>
                {typeof item.count === "number" && item.count > 0 && (
                  <span
                    className={`text-[11px] tabular px-1.5 py-0.5 rounded-md font-medium ${
                      item.id === "threats"
                        ? "text-rose-300 bg-rose-500/20 border border-rose-500/30"
                        : "text-sky-200 bg-sky-500/15 border border-sky-500/25"
                    }`}
                  >
                    {item.count}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        {/* Connected Assets Switcher */}
        <div className="space-y-1.5">
          <div className="px-2 pb-1 flex items-center justify-between">
            <span className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
              Assets ({assets.length})
            </span>
            <button
              type="button"
              onClick={openAddModal}
              className="inline-flex items-center gap-1 text-[11px] font-medium text-sky-400 hover:text-sky-300 cursor-pointer"
            >
              <Plus className="w-3 h-3" />
              Add
            </button>
          </div>

          {assets.length === 0 ? (
            <div className="mx-1 rounded-lg border border-dashed border-slate-600/40 p-3 text-xs text-slate-400 space-y-2">
              <p>No sites or APIs connected.</p>
              <button
                type="button"
                onClick={openAddModal}
                className="w-full py-1.5 rounded-md bg-blue-600 hover:bg-blue-500 text-white text-xs font-medium cursor-pointer"
              >
                Connect Site / App
              </button>
            </div>
          ) : (
            <div className="space-y-1">
              {assets.map((asset) => {
                const active = asset.id === selectedAssetId;
                return (
                  <button
                    key={asset.id}
                    type="button"
                    onClick={() =>
                      navigateTo(
                        activeView === "admin" || activeView === "security"
                          ? "overview"
                          : activeView,
                        asset.id
                      )
                    }
                    className={`w-full text-left px-2.5 py-2 rounded-lg border transition cursor-pointer ${
                      active
                        ? "bg-blue-600/15 border-blue-400/35 text-white"
                        : "border-transparent text-slate-300 hover:text-white hover:bg-white/[0.04]"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="flex items-center gap-2 min-w-0">
                        <span
                          className={`w-2 h-2 rounded-full shrink-0 ${scoreDotClass(
                            asset.security_score
                          )}`}
                        />
                        <span className="text-xs font-medium truncate">{asset.name}</span>
                      </span>
                      <span className={`text-xs font-mono font-semibold tabular ${scoreTextClass(asset.security_score)}`}>
                        {asset.security_score}
                      </span>
                    </div>
                    <div className="pl-4 text-[11px] text-slate-400 truncate mt-0.5">
                      {asset.hostname} · {pluralize(asset.open_incidents, "threat")}
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </div>
      </div>

      {/* Footer Account */}
      <div className="p-3 border-t border-slate-400/15 flex items-center justify-between gap-2 shrink-0 bg-[#0b1120]">
        <div className="min-w-0">
          <div className="flex items-center gap-1.5">
            <span className="text-xs font-medium text-slate-200 truncate">{initialUser.name}</span>
            {initialUser.isPlatformAdmin && (
              <span className="px-1.5 py-0.2 rounded text-[9px] font-semibold uppercase bg-violet-500/20 text-violet-300 border border-violet-500/30">
                Admin
              </span>
            )}
          </div>
          <div className="text-[11px] text-slate-400 truncate">{initialUser.email}</div>
        </div>
        <button
          type="button"
          onClick={handleLogout}
          title="Sign out"
          aria-label="Sign out"
          className="p-1.5 rounded-md text-slate-400 hover:text-white hover:bg-white/[0.08] shrink-0 cursor-pointer"
        >
          <LogOut className="w-4 h-4" />
        </button>
      </div>
    </div>
  );

  const activeGuideSnippets = activeGuide ? Object.entries(activeGuide.guide.snippets) : [];
  const selectedGuideSnippet = activeGuide
    ? (activeGuide.guide.snippets[guideStackTab] ?? activeGuide.primarySnippet)
    : null;

  return (
    <div className="min-h-screen flex sg-app-bg text-slate-100">
      {/* Desktop Left Rail */}
      <aside className="hidden lg:flex lg:w-64 lg:shrink-0 lg:flex-col border-r border-slate-400/15 bg-[#0d1322] sticky top-0 h-screen">
        {renderSidebarBody(false)}
      </aside>

      {/* Mobile Navigation Drawer (<dialog>) */}
      <dialog
        ref={drawerRef}
        id="mobile-nav-drawer"
        className="sg-drawer lg:hidden"
        aria-label="Navigation drawer"
        {...({ closedby: "any" } as Record<string, string>)}
      >
        {renderSidebarBody(true)}
      </dialog>

      {/* Main Content Area */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Top Context Bar */}
        <header className="h-14 border-b border-slate-400/15 bg-[#0a0f1d]/90 backdrop-blur sticky top-0 z-20 px-4 sm:px-6 flex items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 min-w-0">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              aria-label="Open menu"
              aria-controls="mobile-nav-drawer"
              aria-expanded={mobileNavOpen}
              className="lg:hidden p-1.5 -ml-1.5 rounded-md text-slate-400 hover:text-white hover:bg-white/[0.06] cursor-pointer"
            >
              <Menu className="w-4 h-4" />
            </button>

            <div className="flex items-center gap-1.5 text-xs min-w-0">
              <span className="text-slate-400 hidden sm:inline truncate">
                {initialUser.workspaceName}
              </span>
              {currentAsset && activeView !== "admin" && activeView !== "security" && (
                <>
                  <ChevronRight className="w-3.5 h-3.5 text-slate-600 hidden sm:inline shrink-0" />
                  <span className="text-slate-200 font-medium truncate">{currentAsset.name}</span>
                </>
              )}
              <ChevronRight className="w-3.5 h-3.5 text-slate-600 shrink-0" />
              <span className="text-sky-300 font-semibold truncate">{activeViewLabel}</span>
            </div>

            <span
              className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[11px] border shrink-0 ${
                sseStatus === "live"
                  ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                  : "border-amber-500/30 bg-amber-500/10 text-amber-300"
              }`}
              title="Real-time Server-Sent Events connection"
            >
              <span
                className={`w-1.5 h-1.5 rounded-full ${
                  sseStatus === "live" ? "bg-emerald-400 animate-pulse" : "bg-amber-400"
                }`}
              />
              <span className="hidden sm:inline">
                {sseStatus === "live" ? "Live" : "Syncing"}
              </span>
            </span>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            {currentAsset && activeView !== "admin" && activeView !== "security" ? (
              <>
                <a
                  href={`/api/assets/${currentAsset.id}/export?format=markdown`}
                  className="hidden sm:inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md border border-slate-400/20 bg-[#131b2e] hover:bg-slate-800 text-xs text-slate-200"
                  title="Export Markdown Security Report"
                >
                  <Download className="w-3.5 h-3.5 text-sky-400" />
                  .md
                </a>
                <a
                  href={`/api/assets/${currentAsset.id}/export?format=json`}
                  className="hidden sm:inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md border border-slate-400/20 bg-[#131b2e] hover:bg-slate-800 text-xs text-slate-200"
                  title="Export JSON Security Report"
                >
                  <Download className="w-3.5 h-3.5 text-emerald-400" />
                  .json
                </a>
                <button
                  type="button"
                  disabled={scanning}
                  onClick={handleRunScan}
                  className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-md bg-gradient-to-r from-blue-600 to-indigo-600 hover:from-blue-500 hover:to-indigo-500 disabled:opacity-60 text-xs font-semibold text-white shadow-sm shadow-blue-950/60 whitespace-nowrap cursor-pointer"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${scanning ? "animate-spin" : ""}`} />
                  {scanning ? (
                    "Scanning..."
                  ) : (
                    <>
                      <span className="sm:hidden">Scan</span>
                      <span className="hidden sm:inline">Scan Website</span>
                    </>
                  )}
                </button>
                <button
                  type="button"
                  onClick={handleDeleteAsset}
                  aria-label="Delete Asset"
                  title="Delete Asset"
                  className="p-1.5 rounded-md border border-slate-400/20 text-slate-400 hover:text-rose-400 hover:border-rose-500/40 cursor-pointer"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                </button>
              </>
            ) : (
              <button
                type="button"
                onClick={openAddModal}
                className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-md bg-blue-600 hover:bg-blue-500 text-xs font-semibold text-white cursor-pointer"
              >
                <Plus className="w-3.5 h-3.5" />
                Connect Site / App
              </button>
            )}
          </div>
        </header>

        {/* Main Workspace Canvas */}
        <main className="flex-1 max-w-6xl w-full mx-auto px-4 sm:px-6 py-6 space-y-6">
          {/* Status & One-Time Key Banners */}
          {banner && (
            <div
              role="status"
              className={`rounded-lg border px-4 py-2.5 text-xs flex items-center justify-between gap-3 ${
                banner.kind === "ok"
                  ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-200"
                  : "border-rose-500/40 bg-rose-500/10 text-rose-200"
              }`}
            >
              <span>{banner.text}</span>
              <button
                type="button"
                onClick={() => setBanner(null)}
                className="text-xs underline shrink-0 cursor-pointer"
              >
                Dismiss
              </button>
            </div>
          )}

          {revealedKey && (
            <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-4 space-y-2">
              <div className="flex items-center justify-between gap-2">
                <div className="text-xs font-semibold text-amber-200 flex items-center gap-2">
                  <KeyRound className="w-3.5 h-3.5" />
                  Save Your New API Key Now (Shown Once)
                </div>
                <button
                  type="button"
                  onClick={() => setRevealedKey(null)}
                  className="text-xs text-amber-300 underline cursor-pointer"
                >
                  Hide
                </button>
              </div>
              <div className="flex items-center gap-2">
                <code className="flex-1 rounded-md border border-slate-400/20 bg-[#070b14] px-3 py-1.5 text-xs text-emerald-300 font-mono break-all">
                  {revealedKey}
                </code>
                <button
                  type="button"
                  onClick={() => copyText(revealedKey, "raw-key")}
                  className="px-3 py-1.5 rounded-md bg-amber-600 hover:bg-amber-500 text-xs font-semibold text-white inline-flex items-center gap-1.5 shrink-0 cursor-pointer"
                >
                  <Copy className="w-3.5 h-3.5" />
                  {copiedId === "raw-key" ? "Copied" : "Copy"}
                </button>
              </div>
            </div>
          )}

          {/* ACCOUNT SECURITY VIEW */}
          {activeView === "security" && (
            <div className="space-y-6">
              <div>
                <h1 className="text-lg font-semibold text-white">Account Security &amp; Sessions</h1>
                <p className="text-xs text-slate-400">
                  Manage active login sessions across devices and rotate your password.
                </p>
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
                {/* Active Sessions */}
                <section className="lg:col-span-7 rounded-xl border border-slate-400/15 bg-[#0d1322] overflow-hidden">
                  <div className="px-4 py-3 border-b border-slate-400/15 flex items-center justify-between gap-2 bg-[#11192c]">
                    <div className="flex items-center gap-2">
                      <KeyRound className="w-4 h-4 text-cyan-400" />
                      <h2 className="text-xs font-semibold text-white">
                        Active Sessions ({sessions.length})
                      </h2>
                    </div>
                    {sessions.length > 1 && (
                      <button
                        type="button"
                        onClick={() => handleRevokeSession({ revokeOthers: true })}
                        className="px-2.5 py-1 rounded border border-rose-500/30 bg-rose-500/10 hover:bg-rose-500/20 text-[11px] font-medium text-rose-300 cursor-pointer"
                      >
                        Sign out other devices
                      </button>
                    )}
                  </div>
                  <div className="divide-y divide-slate-400/10">
                    {sessions.length === 0 ? (
                      <div className="p-6 text-xs text-slate-400 text-center">
                        No active sessions found.
                      </div>
                    ) : (
                      sessions.map((s) => (
                        <div
                          key={s.id}
                          className="p-4 flex items-center justify-between gap-3"
                        >
                          <div className="min-w-0 space-y-1">
                            <div className="flex items-center gap-2">
                              <span className="text-xs font-mono font-medium text-slate-200">
                                {s.ip_address ?? "127.0.0.1"}
                              </span>
                              {s.isCurrent && (
                                <span className="px-2 py-0.5 rounded-full text-[10px] font-medium bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">
                                  Current Session
                                </span>
                              )}
                            </div>
                            <div className="text-[11px] text-slate-400 truncate">
                              {s.user_agent ?? "Browser Session"}
                            </div>
                            <div className="text-[11px] font-mono tabular text-slate-500">
                              Created: {formatTime(s.created_at)} · Expires: {formatTime(s.expires_at)}
                            </div>
                          </div>
                          {!s.isCurrent && (
                            <button
                              type="button"
                              onClick={() => handleRevokeSession({ sessionId: s.id })}
                              className="px-2.5 py-1 rounded border border-rose-500/30 text-xs text-rose-300 hover:bg-rose-500/10 shrink-0 cursor-pointer"
                            >
                              Revoke
                            </button>
                          )}
                        </div>
                      ))
                    )}
                  </div>
                </section>

                {/* Change Password */}
                <form
                  onSubmit={handleChangePassword}
                  className="lg:col-span-5 rounded-xl border border-slate-400/15 bg-[#0d1322] p-5 space-y-4 self-start"
                >
                  <input
                    type="email"
                    name="username"
                    autoComplete="username"
                    value={initialUser.email}
                    readOnly
                    hidden
                    aria-hidden="true"
                    tabIndex={-1}
                  />
                  <div className="flex items-center gap-2 border-b border-slate-400/15 pb-3">
                    <Lock className="w-4 h-4 text-sky-400" />
                    <h2 className="text-xs font-semibold text-white">Change Password</h2>
                  </div>
                  <div>
                    <label
                      htmlFor="pw-current"
                      className="block text-xs font-medium text-slate-300 mb-1.5"
                    >
                      Current Password
                    </label>
                    <input
                      id="pw-current"
                      name="currentPassword"
                      type="password"
                      autoComplete="current-password"
                      required
                      value={currentPw}
                      onChange={(e) => setCurrentPw(e.target.value)}
                      className="w-full rounded-md border border-slate-400/20 bg-[#070b14] px-3 py-2 text-xs text-white focus:border-blue-500 focus:outline-none"
                    />
                  </div>
                  <div>
                    <label
                      htmlFor="pw-new"
                      className="block text-xs font-medium text-slate-300 mb-1.5"
                    >
                      New Password
                    </label>
                    <input
                      id="pw-new"
                      name="newPassword"
                      type="password"
                      autoComplete="new-password"
                      required
                      minLength={8}
                      value={newPw}
                      onChange={(e) => setNewPw(e.target.value)}
                      placeholder="At least 8 characters"
                      className="w-full rounded-md border border-slate-400/20 bg-[#070b14] px-3 py-2 text-xs text-white focus:border-blue-500 focus:outline-none"
                    />
                  </div>
                  <button
                    type="submit"
                    disabled={changingPw}
                    className="w-full py-2 rounded-md bg-blue-600 hover:bg-blue-500 disabled:opacity-60 text-xs font-semibold text-white cursor-pointer"
                  >
                    {changingPw ? "Rotating password..." : "Update Password & Sign Out Others"}
                  </button>
                </form>
              </div>
            </div>
          )}

          {/* PLATFORM ADMIN VIEW */}
          {activeView === "admin" && initialUser.isPlatformAdmin && (
            <div className="space-y-6">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div>
                  <h1 className="text-lg font-semibold text-white flex items-center gap-2">
                    <ShieldCheck className="w-5 h-5 text-violet-400" />
                    Platform Admin &amp; Database Console
                  </h1>
                  <p className="text-xs text-slate-400">
                    Manage registered users, workspace health, IP blocklists, rate limits, and the
                    global security audit trail.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => loadAdminOverview(adminUserSearch)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-violet-500/30 bg-violet-500/10 hover:bg-violet-500/20 text-xs font-medium text-violet-200 self-start sm:self-auto cursor-pointer"
                >
                  <RefreshCw className="w-3.5 h-3.5" />
                  Refresh Telemetry
                </button>
              </div>

              {/* System & DB Telemetry Cards */}
              {adminData && (
                <>
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-3.5">
                    <div className="rounded-xl border border-violet-500/30 bg-gradient-to-br from-violet-500/10 to-[#0d1322] p-4">
                      <div className="text-[11px] text-violet-300 font-medium">Registered Users</div>
                      <div className="text-2xl font-bold text-white tabular mt-1">
                        {adminData.stats.users}
                      </div>
                      <div className="text-[11px] text-slate-400 mt-0.5 tabular">
                        {adminData.stats.activeSessions} active session(s)
                      </div>
                    </div>
                    <div className="rounded-xl border border-sky-500/30 bg-gradient-to-br from-sky-500/10 to-[#0d1322] p-4">
                      <div className="text-[11px] text-sky-300 font-medium">Workspaces &amp; Assets</div>
                      <div className="text-2xl font-bold text-white tabular mt-1">
                        {adminData.stats.assets}
                      </div>
                      <div className="text-[11px] text-slate-400 mt-0.5 tabular">
                        across {adminData.stats.workspaces} workspace(s)
                      </div>
                    </div>
                    <div className="rounded-xl border border-emerald-500/30 bg-gradient-to-br from-emerald-500/10 to-[#0d1322] p-4">
                      <div className="text-[11px] text-emerald-300 font-medium">
                        {adminData.system.dbEngine ?? `SQLite (${adminData.system.sqliteJournalMode})`}
                      </div>
                      <div className="text-2xl font-bold text-white tabular mt-1">
                        {adminData.system.dbSizeBytes > 0
                          ? formatBytes(adminData.system.dbSizeBytes)
                          : adminData.system.dbEngine?.includes("SQLite")
                            ? "0 B"
                            : "Connected"}
                      </div>
                      <div className="text-[11px] text-slate-400 mt-0.5 tabular">
                        {adminData.stats.totalEvents} stored events
                      </div>
                    </div>
                    <div className="rounded-xl border border-amber-500/30 bg-gradient-to-br from-amber-500/10 to-[#0d1322] p-4">
                      <div className="text-[11px] text-amber-300 font-medium">Rate Limiter &amp; Bans</div>
                      <div className="text-2xl font-bold text-white tabular mt-1">
                        {adminData.system.rateLimiter.activeBuckets}
                      </div>
                      <div className="text-[11px] text-slate-400 mt-0.5 tabular">
                        / {adminData.system.rateLimiter.maxBuckets.toLocaleString()} buckets · {adminData.stats.blockedIps} blocked IPs
                      </div>
                    </div>
                  </div>

                  {/* Users Directory */}
                  <section className="rounded-xl border border-slate-400/15 bg-[#0d1322] overflow-hidden">
                    <div className="px-4 py-3 border-b border-slate-400/15 flex flex-col sm:flex-row sm:items-center justify-between gap-3 bg-[#11192c]">
                      <div className="flex items-center gap-2">
                        <Users className="w-4 h-4 text-violet-400" />
                        <h2 className="text-xs font-semibold text-white">
                          User Accounts &amp; Access Control
                        </h2>
                      </div>
                      <div className="relative">
                        <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                        <input
                          id="admin-user-search"
                          name="adminUserSearch"
                          type="search"
                          aria-label="Search users"
                          value={adminUserSearch}
                          onChange={(e) => setAdminUserSearch(e.target.value)}
                          placeholder="Search email or name..."
                          className="w-56 rounded-md border border-slate-400/20 bg-[#070b14] pl-8 pr-2.5 py-1.5 text-xs text-white placeholder-slate-500"
                        />
                      </div>
                    </div>
                    <div tabIndex={0} role="region" aria-label="User directory" className="table-wrapper border-0 rounded-none">
                      <table className="sg-table">
                        <thead>
                          <tr>
                            <th>User</th>
                            <th>Workspace</th>
                            <th>Status</th>
                            <th>Sessions / Assets</th>
                            <th>Admin Actions</th>
                          </tr>
                        </thead>
                        <tbody>
                          {adminData.users.map((u) => {
                            const isSelf = u.id === initialUser.id;
                            const isLocked = Boolean(u.locked_until && u.locked_until > new Date().toISOString());
                            return (
                              <tr key={u.id}>
                                <th>
                                  <div className="text-xs font-semibold text-white">{u.name}</div>
                                  <div className="text-[11px] font-mono text-slate-400 font-normal">
                                    {u.email}
                                  </div>
                                </th>
                                <td data-label="Workspace" className="text-xs text-slate-300">
                                  <div>{u.workspace_name ?? "-"}</div>
                                  <div className="text-[11px] text-slate-500 capitalize">
                                    {u.role ?? "member"}
                                  </div>
                                </td>
                                <td data-label="Status">
                                  <div className="flex flex-wrap gap-1">
                                    {u.is_platform_admin === 1 && (
                                      <span className="px-2 py-0.5 rounded text-[10px] border bg-violet-500/20 text-violet-300 border-violet-500/30 uppercase">
                                        Admin
                                      </span>
                                    )}
                                    {u.disabled_at ? (
                                      <span className="px-2 py-0.5 rounded text-[10px] border bg-rose-500/20 text-rose-300 border-rose-500/30 uppercase">
                                        Suspended
                                      </span>
                                    ) : isLocked ? (
                                      <span className="px-2 py-0.5 rounded text-[10px] border bg-amber-500/20 text-amber-300 border-amber-500/30 uppercase">
                                        Locked
                                      </span>
                                    ) : (
                                      <span className="px-2 py-0.5 rounded text-[10px] border bg-emerald-500/15 text-emerald-300 border-emerald-500/30 uppercase">
                                        Active
                                      </span>
                                    )}
                                  </div>
                                </td>
                                <td data-label="Sessions / Assets" className="text-xs font-mono tabular text-slate-300">
                                  {u.active_sessions} sess · {u.asset_count} assets
                                </td>
                                <td data-label="Admin Actions">
                                  <div className="flex flex-wrap gap-1.5">
                                    {!isSelf && (
                                      u.disabled_at ? (
                                        <button
                                          type="button"
                                          disabled={adminBusy}
                                          onClick={() => handleAdminUserAction(u.id, "unsuspend")}
                                          className="px-2 py-1 rounded border border-emerald-500/30 text-[11px] text-emerald-300 hover:bg-emerald-500/10 cursor-pointer"
                                        >
                                          Unsuspend
                                        </button>
                                      ) : (
                                        <button
                                          type="button"
                                          disabled={adminBusy}
                                          onClick={() => handleAdminUserAction(u.id, "suspend")}
                                          className="px-2 py-1 rounded border border-rose-500/30 text-[11px] text-rose-300 hover:bg-rose-500/10 cursor-pointer"
                                        >
                                          Suspend
                                        </button>
                                      )
                                    )}
                                    {isLocked && (
                                      <button
                                        type="button"
                                        disabled={adminBusy}
                                        onClick={() => handleAdminUserAction(u.id, "unlock")}
                                        className="px-2 py-1 rounded border border-amber-500/30 text-[11px] text-amber-300 hover:bg-amber-500/10 cursor-pointer"
                                      >
                                        Unlock
                                      </button>
                                    )}
                                    <button
                                      type="button"
                                      disabled={adminBusy}
                                      onClick={() => handleAdminUserAction(u.id, "revoke_sessions")}
                                      className="px-2 py-1 rounded border border-slate-500/30 text-[11px] text-slate-300 hover:bg-white/[0.06] cursor-pointer"
                                    >
                                      Revoke Sessions
                                    </button>
                                    {!isSelf && (
                                      <button
                                        type="button"
                                        disabled={adminBusy}
                                        onClick={() =>
                                          handleAdminUserAction(
                                            u.id,
                                            u.is_platform_admin === 1 ? "demote_admin" : "promote_admin"
                                          )
                                        }
                                        className="px-2 py-1 rounded border border-violet-500/30 text-[11px] text-violet-300 hover:bg-violet-500/10 cursor-pointer"
                                      >
                                        {u.is_platform_admin === 1 ? "Remove Admin" : "Make Admin"}
                                      </button>
                                    )}
                                  </div>
                                </td>
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>
                  </section>

                  {/* IP Blocklist + Audit Logs */}
                  <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
                    <section className="lg:col-span-5 rounded-xl border border-slate-400/15 bg-[#0d1322] p-4 space-y-4 self-start">
                      <div className="flex items-center gap-2 border-b border-slate-400/15 pb-3">
                        <ShieldBan className="w-4 h-4 text-rose-400" />
                        <h2 className="text-xs font-semibold text-white">IP Blocklist</h2>
                      </div>
                      <form onSubmit={handleBlockIp} className="space-y-2.5">
                        <input
                          id="block-ip-input"
                          name="blockIp"
                          type="text"
                          required
                          aria-label="IP address to block"
                          value={blockIpInput}
                          onChange={(e) => setBlockIpInput(e.target.value)}
                          placeholder="e.g. 198.51.100.42"
                          className="w-full rounded-md border border-slate-400/20 bg-[#070b14] px-3 py-1.5 text-xs font-mono text-white"
                        />
                        <input
                          id="block-reason-input"
                          name="blockReason"
                          type="text"
                          aria-label="Reason for blocking IP"
                          value={blockReasonInput}
                          onChange={(e) => setBlockReasonInput(e.target.value)}
                          placeholder="Reason (e.g. Credential stuffing)"
                          className="w-full rounded-md border border-slate-400/20 bg-[#070b14] px-3 py-1.5 text-xs text-white"
                        />
                        <button
                          type="submit"
                          disabled={adminBusy}
                          className="w-full py-1.5 rounded-md bg-rose-600 hover:bg-rose-500 text-xs font-semibold text-white cursor-pointer"
                        >
                          Block IP Address
                        </button>
                      </form>

                      <div className="divide-y divide-slate-400/10">
                        {adminData.blockedIps.length === 0 ? (
                          <div className="py-3 text-xs text-slate-500 text-center">
                            No blocked IPs configured.
                          </div>
                        ) : (
                          adminData.blockedIps.map((b) => (
                            <div key={b.ip} className="py-2.5 flex items-center justify-between gap-2">
                              <div className="min-w-0">
                                <div className="text-xs font-mono text-rose-300">{b.ip}</div>
                                <div className="text-[11px] text-slate-400 truncate">{b.reason}</div>
                              </div>
                              <button
                                type="button"
                                onClick={() => handleUnblockIp(b.ip)}
                                className="px-2 py-1 rounded border border-slate-500/30 text-[11px] text-slate-300 hover:bg-white/[0.06] shrink-0 cursor-pointer"
                              >
                                Unblock
                              </button>
                            </div>
                          ))
                        )}
                      </div>
                    </section>

                    <section className="lg:col-span-7 rounded-xl border border-slate-400/15 bg-[#0d1322] overflow-hidden">
                      <div className="px-4 py-3 border-b border-slate-400/15 bg-[#11192c] flex items-center gap-2">
                        <Activity className="w-4 h-4 text-amber-400" />
                        <h2 className="text-xs font-semibold text-white">
                          Security Audit Log ({adminData.auditLogs.length})
                        </h2>
                      </div>
                      <div tabIndex={0} role="region" aria-label="Security audit log" className="table-wrapper border-0 rounded-none">
                        <table className="sg-table">
                          <thead>
                            <tr>
                              <th>Action</th>
                              <th>Actor</th>
                              <th>IP</th>
                              <th>Time</th>
                            </tr>
                          </thead>
                          <tbody>
                            {adminData.auditLogs.map((log) => (
                              <tr key={log.id}>
                                <th className="font-mono text-xs text-sky-300">{log.action}</th>
                                <td data-label="Actor" className="text-xs text-slate-300">
                                  {log.actor_email ?? "system"}
                                </td>
                                <td data-label="IP" className="font-mono text-xs tabular text-slate-400">
                                  {log.ip_address ?? "-"}
                                </td>
                                <td data-label="Time" className="text-xs tabular text-slate-400">
                                  {formatTime(log.created_at)}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </section>
                  </div>
                </>
              )}
            </div>
          )}

          {/* ASSET VIEWS */}
          {activeView !== "admin" && activeView !== "security" && !currentAsset && (
            <div className="rounded-xl border border-slate-400/15 bg-[#0d1322] p-10 text-center space-y-4">
              <Globe className="w-8 h-8 text-sky-400 mx-auto" />
              <div className="space-y-1">
                <h1 className="text-base font-semibold text-white">
                  Connect your first website or API
                </h1>
                <p className="text-xs text-slate-400 max-w-md mx-auto">
                  Add a public URL to run TLS, header, CORS, and DNS checks, or generate an
                  ingestion key to monitor runtime attacks live.
                </p>
              </div>
              <button
                type="button"
                onClick={openAddModal}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-md bg-blue-600 hover:bg-blue-500 text-xs font-semibold text-white cursor-pointer"
              >
                <Plus className="w-3.5 h-3.5" />
                Connect Site / App
              </button>
            </div>
          )}

          {activeView !== "admin" && activeView !== "security" && currentAsset && (
            <>
              {/* VIEW: OVERVIEW */}
              {activeView === "overview" && (
                <div className="space-y-6">
                  {/* Asset Posture Summary Strip */}
                  <div className="rounded-xl border border-blue-500/25 bg-gradient-to-r from-[#101930] via-[#0d1322] to-[#0e1b2c] p-5 flex flex-col md:flex-row md:items-center justify-between gap-6 shadow-lg shadow-black/30">
                    <div className="flex items-center gap-4 min-w-0">
                      <ScoreRing score={currentAsset.security_score} />
                      <div className="min-w-0 space-y-1">
                        <div className="flex items-center gap-2 flex-wrap">
                          <h1 className="text-base font-bold text-white truncate">
                            {currentAsset.name}
                          </h1>
                          <span className="px-2 py-0.5 rounded text-[11px] font-mono bg-blue-500/15 text-sky-300 border border-blue-500/30">
                            {currentAsset.stack_type}
                          </span>
                          {currentAsset.verified_at ? (
                            <span className="inline-flex items-center gap-1 text-[11px] text-emerald-400">
                              <CheckCircle2 className="w-3 h-3" /> Owner Verified
                              {currentAsset.verification_method === "api_key" ? " (API Key)" : ""}
                            </span>
                          ) : (
                            <span className="inline-flex items-center gap-1 text-[11px] text-amber-300">
                              <Lock className="w-3 h-3" /> Privacy Locked (Verify Ownership)
                            </span>
                          )}
                          {currentAsset.sdk_connected_at && (
                            <span className="px-1.5 py-0.5 rounded text-[10px] font-medium bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">
                              SDK Active
                            </span>
                          )}
                        </div>
                        <div className="text-xs font-mono text-slate-300 truncate">
                          {currentAsset.base_url}
                        </div>
                        <div className="text-[11px] text-slate-400 tabular flex flex-wrap items-center gap-x-2 gap-y-1">
                          <span>Last scan: {formatTime(currentAsset.last_scan_at)}</span>
                          {(currentAsset.pages_crawled_count ?? 0) > 0 && (
                            <span className="text-cyan-300">
                              · {pluralize(currentAsset.pages_crawled_count ?? 0, "page")} audited
                            </span>
                          )}
                          {typeof currentAsset.ssl_days_remaining === "number" && (
                            <span
                              className={
                                currentAsset.ssl_days_remaining <= 14
                                  ? "text-rose-300 font-medium"
                                  : "text-emerald-300"
                              }
                            >
                              · TLS {currentAsset.ssl_days_remaining}d left
                            </span>
                          )}
                          {typeof currentAsset.last_latency_ms === "number" && (
                            <span className="text-sky-300">
                              · {currentAsset.last_latency_ms}ms
                            </span>
                          )}
                          {currentAsset.scan_interval_hours
                            ? `· Auto-scan every ${currentAsset.scan_interval_hours}h`
                            : ""}
                        </div>
                      </div>
                    </div>

                    {/* Colorful Severity Distribution */}
                    <div className="grid grid-cols-5 gap-3 border-t md:border-t-0 md:border-l border-slate-400/15 pt-4 md:pt-0 md:pl-6 shrink-0">
                      {[
                        { label: "Critical", val: severityCounts.critical, cls: "text-rose-400" },
                        { label: "High", val: severityCounts.high, cls: "text-orange-400" },
                        { label: "Medium", val: severityCounts.medium, cls: "text-amber-400" },
                        { label: "Low", val: severityCounts.low, cls: "text-sky-400" },
                        { label: "Events", val: totalEventsCount, cls: "text-emerald-400" },
                      ].map((m) => (
                        <div key={m.label} className="text-left md:text-right">
                          <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                            {m.label}
                          </div>
                          <div className={`text-xl font-bold tabular mt-0.5 ${m.cls}`}>
                            {m.val}
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>

                  {/* Owner-Only Privacy Lock Prompt if unverified */}
                  {!currentAsset.verified_at && (
                    <div className="rounded-xl border border-amber-500/30 bg-amber-500/[0.08] px-4 py-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                      <div className="space-y-1.5 text-xs">
                        <div className="font-semibold text-amber-200 flex items-center gap-1.5">
                          <Lock className="w-3.5 h-3.5" />
                          Owner Privacy Lock: Connect API Key or Verify Domain Before Auditing
                        </div>
                        <div className="text-slate-300 leading-relaxed">
                          Only the real owner can scan pages &amp; view weaknesses. Verify in one step via{" "}
                          <code className="text-sky-300 font-mono">X-TraceWard-Verify</code> SDK header,{" "}
                          <code className="text-sky-300 font-mono">&lt;meta name=&quot;traceward-verification&quot;&gt;</code>,{" "}
                          DNS TXT <code className="text-sky-300 font-mono">_traceward.{currentAsset.hostname}</code>, or{" "}
                          <code className="text-sky-300 font-mono">/.well-known/traceward-verify.txt</code> →{" "}
                          <code className="text-amber-300 font-mono">{currentAsset.verify_token}</code>
                        </div>
                      </div>
                      <button
                        type="button"
                        disabled={verifying}
                        onClick={handleVerifyDomain}
                        className="px-3 py-1.5 rounded-md border border-amber-400/35 bg-amber-500/15 hover:bg-amber-500/25 text-xs font-medium text-amber-200 shrink-0 whitespace-nowrap cursor-pointer"
                      >
                        {verifying ? "Checking..." : "Verify Ownership"}
                      </button>
                    </div>
                  )}

                  {/* Two-column summary: Priority Findings + Active Incidents */}
                  <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                    <div className="rounded-xl border border-slate-400/15 bg-[#0d1322] overflow-hidden">
                      <div className="px-4 py-3 border-b border-slate-400/15 bg-[#11192c] flex items-center justify-between">
                        <h2 className="text-xs font-semibold uppercase tracking-wider text-amber-300 flex items-center gap-2">
                          <ShieldAlert className="w-3.5 h-3.5" />
                          Open Posture Issues ({openFindingsCount})
                        </h2>
                        <button
                          type="button"
                          onClick={() => navigateTo("audit")}
                          className="text-xs text-sky-400 hover:text-sky-300 cursor-pointer"
                        >
                          View all →
                        </button>
                      </div>
                      <div className="divide-y divide-slate-400/10">
                        {(assetDetail?.findings.filter((f) => f.status === "open") ?? []).slice(0, 5)
                          .length === 0 ? (
                          <div className="p-6 text-xs text-slate-400 text-center">
                            No open posture findings. Click <strong>Scan Website</strong> to audit.
                          </div>
                        ) : (
                          assetDetail?.findings
                            .filter((f) => f.status === "open")
                            .slice(0, 5)
                            .map((f) => (
                              <div
                                key={f.id}
                                className="px-4 py-3 flex items-center justify-between gap-3 hover:bg-white/[0.02]"
                              >
                                <div className="min-w-0">
                                  <div className="text-xs font-medium text-slate-100 truncate">
                                    {f.title}
                                  </div>
                                  <div className="text-[11px] text-slate-400 mt-0.5">{f.category}</div>
                                </div>
                                <div className="flex items-center gap-2 shrink-0">
                                  <span
                                    className={`px-2 py-0.5 rounded text-[10px] border uppercase ${
                                      SEVERITY_PILL[f.severity] ?? SEVERITY_PILL.info
                                    }`}
                                  >
                                    {f.severity}
                                  </span>
                                  <button
                                    type="button"
                                    onClick={() => openFixGuide(f.fixGuide)}
                                    className="text-xs text-sky-400 hover:text-sky-300 font-medium cursor-pointer"
                                  >
                                    Fix
                                  </button>
                                </div>
                              </div>
                            ))
                        )}
                      </div>
                    </div>

                    <div className="rounded-xl border border-slate-400/15 bg-[#0d1322] overflow-hidden">
                      <div className="px-4 py-3 border-b border-slate-400/15 bg-[#11192c] flex items-center justify-between">
                        <h2 className="text-xs font-semibold uppercase tracking-wider text-rose-300 flex items-center gap-2">
                          <Activity className="w-3.5 h-3.5" />
                          Active Live Threats ({openIncidentsCount})
                        </h2>
                        <button
                          type="button"
                          onClick={() => navigateTo("threats")}
                          className="text-xs text-sky-400 hover:text-sky-300 cursor-pointer"
                        >
                          View all →
                        </button>
                      </div>
                      <div className="divide-y divide-slate-400/10">
                        {(
                          assetDetail?.incidents.filter(
                            (i) => i.status === "open" || i.status === "investigating"
                          ) ?? []
                        ).slice(0, 5).length === 0 ? (
                          <div className="p-6 text-xs text-slate-400 text-center">
                            No active threats detected. Connect the SDK or open{" "}
                            <strong>Live Threats</strong> to simulate traffic.
                          </div>
                        ) : (
                          assetDetail?.incidents
                            .filter((i) => i.status === "open" || i.status === "investigating")
                            .slice(0, 5)
                            .map((inc) => (
                              <div
                                key={inc.id}
                                className="px-4 py-3 flex items-center justify-between gap-3 hover:bg-white/[0.02]"
                              >
                                <div className="min-w-0">
                                  <div className="text-xs font-medium text-slate-100 truncate">
                                    {inc.title}
                                  </div>
                                  <div className="text-[11px] text-slate-400 font-mono tabular mt-0.5">
                                    {inc.source_ip ?? "unknown"} · ×{pluralize(inc.occurrence_count, "hit")}
                                  </div>
                                </div>
                                <div className="flex items-center gap-2 shrink-0">
                                  <span
                                    className={`px-2 py-0.5 rounded text-[10px] border uppercase ${
                                      SEVERITY_PILL[inc.severity] ?? SEVERITY_PILL.medium
                                    }`}
                                  >
                                    {inc.severity}
                                  </span>
                                  <button
                                    type="button"
                                    onClick={() => openFixGuide(inc.fixGuide)}
                                    className="text-xs text-sky-400 hover:text-sky-300 font-medium cursor-pointer"
                                  >
                                    Fix
                                  </button>
                                </div>
                              </div>
                            ))
                        )}
                      </div>
                    </div>
                  </div>

                  {/* All Assets Rollup (shown when monitoring >= 2 assets) */}
                  {assets.length >= 2 && (
                    <div className="rounded-xl border border-slate-400/15 bg-[#0d1322] overflow-hidden">
                      <div className="px-4 py-3 border-b border-slate-400/15 bg-[#11192c] flex items-center justify-between">
                        <h2 className="text-xs font-semibold uppercase tracking-wider text-sky-300 flex items-center gap-2">
                          <Globe className="w-3.5 h-3.5" />
                          All Assets Rollup ({assets.length})
                        </h2>
                        <span className="text-[11px] text-slate-400">Click row to switch asset</span>
                      </div>
                      <div className="overflow-x-auto">
                        <table className="w-full text-left text-xs">
                          <thead className="border-b border-slate-400/15 bg-[#0a101d] text-[11px] uppercase tracking-wider text-slate-400">
                            <tr>
                              <th className="px-4 py-2.5 font-medium">Asset</th>
                              <th className="px-4 py-2.5 font-medium">Stack</th>
                              <th className="px-4 py-2.5 font-medium">Score</th>
                              <th className="px-4 py-2.5 font-medium">Open Findings</th>
                              <th className="px-4 py-2.5 font-medium">Active Threats</th>
                              <th className="px-4 py-2.5 font-medium">Last Scan</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-slate-400/10">
                            {assets.map((asset) => {
                              const isCurrent = asset.id === currentAsset.id;
                              return (
                                <tr
                                  key={asset.id}
                                  onClick={() => navigateTo("overview", asset.id)}
                                  className={`cursor-pointer transition-colors ${
                                    isCurrent ? "bg-blue-500/10" : "hover:bg-white/[0.03]"
                                  }`}
                                >
                                  <td className="px-4 py-2.5">
                                    <div className="font-medium text-white flex items-center gap-1.5">
                                      {asset.name}
                                      {isCurrent && (
                                        <span className="px-1.5 py-0.5 rounded bg-sky-500/20 text-[10px] text-sky-300">
                                          Selected
                                        </span>
                                      )}
                                    </div>
                                    <div className="text-[11px] font-mono text-slate-400">
                                      {asset.hostname}
                                    </div>
                                  </td>
                                  <td className="px-4 py-2.5 text-slate-300">{asset.stack_type}</td>
                                  <td className={`px-4 py-2.5 font-bold tabular ${scoreTextClass(asset.security_score)}`}>
                                    {asset.security_score}
                                  </td>
                                  <td className="px-4 py-2.5 tabular text-amber-300">
                                    {asset.open_findings}
                                  </td>
                                  <td className="px-4 py-2.5 tabular text-rose-300">
                                    {asset.open_incidents}
                                  </td>
                                  <td className="px-4 py-2.5 tabular text-slate-400">
                                    {formatTime(asset.last_scan_at)}
                                  </td>
                                </tr>
                              );
                            })}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  )}
                </div>
              )}

              {/* VIEW: POSTURE AUDIT */}
              {activeView === "audit" && (
                <div className="space-y-4">
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                    <div>
                      <h1 className="text-base font-semibold text-white">
                        Posture Audit &amp; Remediation
                      </h1>
                      <p className="text-xs text-slate-400">
                        External TLS, HTTP headers, CORS, DNS, and exposure checks for{" "}
                        <span className="font-mono text-sky-300">{currentAsset.hostname}</span>.
                      </p>
                    </div>
                    {(assetDetail?.findings.length ?? 0) > 0 && (
                      <div className="flex items-center gap-2">
                        <div className="relative">
                          <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                          <input
                            id="finding-search"
                            name="findingSearch"
                            type="search"
                            aria-label="Filter posture findings"
                            value={findingSearch}
                            onChange={(e) => setFindingSearch(e.target.value)}
                            placeholder="Search findings..."
                            className="w-48 sm:w-56 rounded-md border border-slate-400/20 bg-[#0d1322] pl-8 pr-2.5 py-1.5 text-xs text-white placeholder-slate-500 focus:border-blue-500 focus:outline-none"
                          />
                        </div>
                        <select
                          id="finding-severity-filter"
                          name="findingSeverityFilter"
                          aria-label="Filter findings by severity"
                          value={findingSeverityFilter}
                          onChange={(e) => setFindingSeverityFilter(e.target.value)}
                          className="rounded-md border border-slate-400/20 bg-[#0d1322] px-2.5 py-1.5 text-xs text-slate-200"
                        >
                          <option value="all">All Severities</option>
                          <option value="critical">Critical</option>
                          <option value="high">High</option>
                          <option value="medium">Medium</option>
                          <option value="low">Low</option>
                          <option value="info">Info</option>
                        </select>
                      </div>
                    )}
                  </div>

                  {filteredFindings.length === 0 ? (
                    <div className="rounded-xl border border-slate-400/15 bg-[#0d1322] p-8 text-center text-xs text-slate-400">
                      {(assetDetail?.findings.length ?? 0) === 0
                        ? "No posture findings recorded yet. Click Scan Website in the top bar to audit."
                        : "No findings match your active filter."}
                    </div>
                  ) : (
                    <div
                      tabIndex={0}
                      role="region"
                      aria-labelledby="findings-table-caption"
                      className="table-wrapper"
                    >
                      <table className="sg-table">
                        <caption id="findings-table-caption" className="sr-only">
                          Security posture findings for {currentAsset.name}
                        </caption>
                        <thead>
                          <tr>
                            <th>Finding</th>
                            <th>Severity</th>
                            <th>Status</th>
                            <th>Evidence</th>
                            <th>Actions</th>
                          </tr>
                        </thead>
                        <tbody>
                          {filteredFindings.map((f) => (
                            <tr key={f.id}>
                              <th>
                                <div>{f.title}</div>
                                <div className="text-[11px] text-slate-400 font-normal">
                                  {f.category}
                                </div>
                              </th>
                              <td data-label="Severity">
                                <span
                                  className={`inline-block px-2 py-0.5 rounded text-[10px] border uppercase ${
                                    SEVERITY_PILL[f.severity] ?? SEVERITY_PILL.info
                                  }`}
                                >
                                  {f.severity}
                                </span>
                              </td>
                              <td data-label="Status">
                                <span className="text-xs capitalize text-slate-300">{f.status}</span>
                              </td>
                              <td data-label="Evidence" className="text-xs text-slate-300 max-w-xs">
                                {f.evidence}
                              </td>
                              <td data-label="Actions">
                                <div className="flex flex-nowrap items-center gap-1.5 whitespace-nowrap">
                                  <button
                                    type="button"
                                    onClick={() => openFixGuide(f.fixGuide)}
                                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-sky-500/35 bg-sky-500/15 hover:bg-sky-500/25 text-sky-300 text-xs shrink-0 whitespace-nowrap cursor-pointer"
                                  >
                                    <Wrench className="w-3 h-3" />
                                    Fix Guide
                                  </button>
                                  {f.status === "open" ? (
                                    <button
                                      type="button"
                                      onClick={() => handleFindingStatus(f.id, "resolved")}
                                      className="px-2 py-1 rounded border border-slate-500/30 text-xs text-slate-300 hover:text-white hover:bg-white/[0.06] shrink-0 whitespace-nowrap cursor-pointer"
                                    >
                                      Resolve
                                    </button>
                                  ) : (
                                    <button
                                      type="button"
                                      onClick={() => handleFindingStatus(f.id, "open")}
                                      className="px-2 py-1 rounded border border-slate-500/30 text-xs text-slate-300 hover:text-white hover:bg-white/[0.06] shrink-0 whitespace-nowrap cursor-pointer"
                                    >
                                      Reopen
                                    </button>
                                  )}
                                </div>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}

                  {/* Scan History Timeline */}
                  <div className="rounded-xl border border-slate-400/15 bg-[#0d1322] overflow-hidden">
                    <div className="px-4 py-3 border-b border-slate-400/15 bg-[#11192c] flex items-center justify-between">
                      <h2 className="text-xs font-semibold uppercase tracking-wider text-sky-300 flex items-center gap-2">
                        <Activity className="w-3.5 h-3.5" />
                        Scan History Timeline ({assetDetail?.scanRuns?.length ?? 0})
                      </h2>
                      <span className="text-[11px] text-slate-400">Latest 50 runs retained</span>
                    </div>
                    {(assetDetail?.scanRuns?.length ?? 0) === 0 ? (
                      <div className="p-6 text-center text-xs text-slate-400">
                        No scan runs recorded yet. Click Scan Website to run the first posture audit.
                      </div>
                    ) : (
                      <div className="divide-y divide-slate-400/10">
                        {(assetDetail?.scanRuns ?? []).map((run) => (
                          <div
                            key={run.id}
                            className="px-4 py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs"
                          >
                            <div className="flex items-center gap-3 min-w-0">
                              <span
                                className={`px-2 py-0.5 rounded text-[10px] border uppercase font-semibold shrink-0 ${
                                  run.status === "completed"
                                    ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/30"
                                    : run.status === "failed"
                                      ? "bg-rose-500/15 text-rose-300 border-rose-500/30"
                                      : "bg-sky-500/15 text-sky-300 border-sky-500/30"
                                }`}
                              >
                                {run.status}
                              </span>
                              <span className="font-mono tabular text-slate-300">
                                {formatTime(run.started_at)}
                              </span>
                              {run.error_message && (
                                <span className="text-rose-400 truncate">{run.error_message}</span>
                              )}
                            </div>
                            <div className="flex items-center gap-3 shrink-0">
                              {run.score !== null ? (
                                <span className={`font-bold tabular ${scoreTextClass(run.score)}`}>
                                  Score {run.score}/100
                                </span>
                              ) : (
                                <span className="text-slate-500">Score —</span>
                              )}
                            </div>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
              )}

              {/* VIEW: LIVE THREATS & LOG STREAM */}
              {activeView === "threats" && (
                <div className="space-y-5">
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                    <div>
                      <h1 className="text-base font-semibold text-white">
                        Live Threats &amp; Event Log
                      </h1>
                      <p className="text-xs text-slate-400">
                        Real-time runtime detections from{" "}
                        <code className="font-mono text-sky-300">/api/v1/ingest</code>.
                      </p>
                    </div>
                    <button
                      type="button"
                      onClick={() => setSimulatorOpen((v) => !v)}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-sky-500/30 bg-sky-500/10 hover:bg-sky-500/20 text-xs font-medium text-sky-200 self-start sm:self-auto cursor-pointer"
                    >
                      <Terminal className="w-3.5 h-3.5 text-sky-400" />
                      Test Detection
                      <ChevronDown
                        className={`w-3.5 h-3.5 transition-transform ${
                          simulatorOpen ? "rotate-180" : ""
                        }`}
                      />
                    </button>
                  </div>

                  {/* Collapsible Simulator Toolbar */}
                  {simulatorOpen && (
                    <div className="rounded-xl border border-sky-500/25 bg-[#0d1322] p-3.5 space-y-2.5">
                      <div className="text-[11px] text-slate-300">
                        Trigger local test events through the live detection engine &amp; SSE stream:
                      </div>
                      <div className="flex flex-wrap gap-1.5">
                        {[
                          { id: "brute_force", label: "Brute-Force (6 logins)" },
                          { id: "sqli", label: "SQLi Probe" },
                          { id: "xss", label: "XSS Probe" },
                          { id: "path_traversal", label: "Path Traversal" },
                          { id: "price_tampering", label: "Price Tampering" },
                          { id: "idor_probe", label: "IDOR Account Probe" },
                          { id: "mass_assignment", label: "Mass Assignment" },
                          { id: "error_spike", label: "5xx Spike" },
                          { id: "admin_action", label: "Admin Escalation" },
                        ].map((sim) => (
                          <button
                            key={sim.id}
                            type="button"
                            disabled={Boolean(simulating)}
                            onClick={() => handleSimulate(sim.id)}
                            className="px-2.5 py-1 rounded border border-slate-500/30 bg-[#070b14] hover:border-sky-400 text-xs text-slate-200 disabled:opacity-50 cursor-pointer"
                          >
                            {simulating === sim.id ? "Sending..." : sim.label}
                          </button>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Search & Filter */}
                  <div className="flex flex-col sm:flex-row gap-2.5">
                    <div className="relative flex-1">
                      <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                      <input
                        id="threat-search"
                        name="threatSearch"
                        type="search"
                        aria-label="Filter incidents and events"
                        value={threatSearch}
                        onChange={(e) => setThreatSearch(e.target.value)}
                        placeholder="Filter by IP, route, or rule..."
                        className="w-full rounded-md border border-slate-400/20 bg-[#0d1322] pl-8 pr-3 py-1.5 text-xs text-white placeholder-slate-500 focus:border-blue-500 focus:outline-none"
                      />
                    </div>
                    <select
                      id="incident-status-filter"
                      name="incidentStatusFilter"
                      aria-label="Filter incidents by status"
                      value={incidentStatusFilter}
                      onChange={(e) => setIncidentStatusFilter(e.target.value)}
                      className="rounded-md border border-slate-400/20 bg-[#0d1322] px-3 py-1.5 text-xs text-slate-200"
                    >
                      <option value="all">All Statuses</option>
                      <option value="open">Open</option>
                      <option value="investigating">Investigating</option>
                      <option value="resolved">Resolved</option>
                      <option value="ignored">Ignored</option>
                    </select>
                  </div>

                  {/* Incidents */}
                  <div className="space-y-2.5">
                    <h2 className="text-xs font-semibold uppercase tracking-wider text-rose-300">
                      Detected Incidents ({filteredIncidents.length})
                    </h2>
                    {filteredIncidents.length === 0 ? (
                      <div className="rounded-xl border border-slate-400/15 bg-[#0d1322] p-6 text-center text-xs text-slate-400">
                        No matching incidents. Use <strong>Test Detection</strong> above or send
                        events from your app.
                      </div>
                    ) : (
                      <div className="rounded-xl border border-slate-400/15 bg-[#0d1322] divide-y divide-slate-400/10">
                        {filteredIncidents.map((inc) => {
                          const currentNote =
                            noteDrafts[inc.id] !== undefined
                              ? noteDrafts[inc.id]
                              : (inc.notes ?? "");
                          return (
                            <div key={inc.id} className="p-4 space-y-2.5">
                              <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-2">
                                <div className="flex items-center gap-2 flex-wrap min-w-0 flex-1">
                                  <AlertTriangle className="w-3.5 h-3.5 text-rose-400 shrink-0" />
                                  <span className="text-xs font-semibold text-white break-words min-w-0">
                                    {inc.title}
                                  </span>
                                  <span
                                    className={`px-2 py-0.5 rounded text-[10px] border uppercase shrink-0 ${
                                      SEVERITY_PILL[inc.severity] ?? SEVERITY_PILL.medium
                                    }`}
                                  >
                                    {inc.severity}
                                  </span>
                                  <span className="text-[11px] font-mono tabular text-slate-400 shrink-0">
                                    ×{pluralize(inc.occurrence_count, "hit")}
                                  </span>
                                </div>

                                <div className="flex items-center gap-2 shrink-0 whitespace-nowrap">
                                  <select
                                    id={`incident-status-${inc.id}`}
                                    name={`incidentStatus-${inc.id}`}
                                    aria-label={`Incident status for ${inc.title}`}
                                    value={inc.status}
                                    onChange={(e) =>
                                      handleIncidentStatus(
                                        inc.id,
                                        e.target.value as IncidentRow["status"]
                                      )
                                    }
                                    className="rounded border border-slate-400/20 bg-[#070b14] px-2 py-1 text-xs text-slate-200"
                                  >
                                    <option value="open">Open</option>
                                    <option value="investigating">Investigating</option>
                                    <option value="resolved">Resolved</option>
                                    <option value="ignored">Ignored</option>
                                  </select>
                                  <button
                                    type="button"
                                    onClick={() => openFixGuide(inc.fixGuide)}
                                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-sky-500/35 bg-sky-500/15 hover:bg-sky-500/25 text-sky-300 text-xs shrink-0 whitespace-nowrap cursor-pointer"
                                  >
                                    <Wrench className="w-3 h-3" />
                                    Fix Guide
                                  </button>
                                </div>
                              </div>
                              <p className="text-xs text-slate-300 break-words">{inc.summary}</p>
                              <div className="text-[11px] font-mono tabular text-slate-400">
                                IP {inc.source_ip ?? "unknown"} · Last seen {formatTime(inc.last_seen_at)}
                              </div>
                              <div className="flex items-center gap-2 pt-0.5">
                                <input
                                  id={`incident-note-${inc.id}`}
                                  name={`incidentNote-${inc.id}`}
                                  type="text"
                                  aria-label={`Investigation note for ${inc.title}`}
                                  value={currentNote}
                                  onChange={(e) =>
                                    setNoteDrafts((prev) => ({
                                      ...prev,
                                      [inc.id]: e.target.value,
                                    }))
                                  }
                                  placeholder="Add investigation note..."
                                  className="flex-1 rounded border border-slate-400/15 bg-[#070b14] px-2.5 py-1 text-xs text-slate-200 placeholder-slate-500 focus:border-blue-500 focus:outline-none"
                                />
                                <button
                                  type="button"
                                  disabled={savingNoteId === inc.id}
                                  onClick={() => handleSaveIncidentNote(inc.id)}
                                  className="px-2.5 py-1 rounded border border-slate-400/20 hover:bg-white/[0.06] text-xs text-slate-200 shrink-0 whitespace-nowrap cursor-pointer"
                                >
                                  {savingNoteId === inc.id ? "Saving..." : "Save Note"}
                                </button>
                              </div>
                            </div>
                          );
                        })}
                      </div>
                    )}
                  </div>

                  {/* Audit Log Table */}
                  <div className="space-y-2">
                    <h2 className="text-xs font-semibold uppercase tracking-wider text-sky-300">
                      Ingested Event Stream ({filteredEvents.length})
                    </h2>
                    <div
                      tabIndex={0}
                      role="region"
                      aria-labelledby="events-table-caption"
                      className="table-wrapper"
                    >
                      <table className="sg-table">
                        <caption id="events-table-caption" className="sr-only">
                          Recent security events for {currentAsset.name}
                        </caption>
                        <thead>
                          <tr>
                            <th>Event</th>
                            <th>Severity</th>
                            <th>Source IP</th>
                            <th>Request</th>
                            <th>HTTP</th>
                            <th>Timestamp</th>
                          </tr>
                        </thead>
                        <tbody>
                          {filteredEvents.map((ev) => (
                            <tr key={ev.id}>
                              <th className="font-mono text-xs">{ev.event_type}</th>
                              <td data-label="Severity">
                                <span
                                  className={`inline-block px-2 py-0.5 rounded text-[10px] border uppercase ${
                                    SEVERITY_PILL[ev.severity] ?? SEVERITY_PILL.info
                                  }`}
                                >
                                  {ev.severity}
                                </span>
                              </td>
                              <td data-label="Source IP" className="font-mono text-xs tabular">
                                {ev.source_ip ?? "-"}
                              </td>
                              <td data-label="Request" className="font-mono text-xs max-w-[16rem] truncate">
                                {ev.method ? `${ev.method} ` : ""}
                                {ev.path ?? "/"}
                              </td>
                              <td data-label="HTTP" className="font-mono text-xs tabular">
                                {ev.status_code ?? "-"}
                              </td>
                              <td data-label="Timestamp" className="text-xs text-slate-400 tabular">
                                {formatTime(ev.created_at)}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                </div>
              )}

              {/* VIEW: TRAFFIC & BEHAVIOR ANALYTICS */}
              {activeView === "analytics" && (
                <div className="space-y-6">
                  <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
                    <div>
                      <h1 className="text-base font-semibold text-white flex items-center gap-2">
                        <BarChart3 className="w-4 h-4 text-teal-400" />
                        Website Traffic &amp; User Engagement
                      </h1>
                      <p className="text-xs text-slate-400">
                        Live visitors, daily/weekly/monthly traffic, and exact time spent per page on{" "}
                        <span className="text-sky-300 font-mono">{currentAsset.hostname}</span>.
                      </p>
                    </div>

                    <div className="flex flex-wrap items-center gap-2">
                      <div className="flex rounded-lg bg-[#0d1322] border border-slate-400/20 p-0.5 text-xs">
                        {(
                          [
                            { id: "24h", label: "Today" },
                            { id: "7d", label: "7 Days" },
                            { id: "30d", label: "30 Days" },
                            { id: "90d", label: "90 Days" },
                          ] as const
                        ).map((opt) => (
                          <button
                            key={opt.id}
                            type="button"
                            onClick={() => setAnalyticsRange(opt.id)}
                            className={`px-2.5 py-1 rounded-md transition cursor-pointer ${
                              analyticsRange === opt.id
                                ? "bg-teal-600 text-white font-medium"
                                : "text-slate-300 hover:text-white"
                            }`}
                          >
                            {opt.label}
                          </button>
                        ))}
                      </div>

                      <button
                        type="button"
                        disabled={simulatingTraffic}
                        onClick={handleSimulateTraffic}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-teal-500/35 bg-teal-500/10 hover:bg-teal-500/20 text-xs font-medium text-teal-200 cursor-pointer disabled:opacity-60"
                      >
                        <Sparkles className="w-3.5 h-3.5" />
                        {simulatingTraffic ? "Generating..." : "Simulate Sample Traffic"}
                      </button>
                    </div>
                  </div>

                  {/* Embed 1-Line Tracker Prompt */}
                  <div className="rounded-xl border border-teal-500/25 bg-teal-500/[0.06] p-4 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
                    <div className="space-y-1 min-w-0">
                      <div className="text-xs font-semibold text-teal-200 flex items-center gap-1.5">
                        <Eye className="w-3.5 h-3.5" />
                        Frontend Tracker Key (<code className="font-mono">{trackerTokenHint}</code>) — Browser-Safe
                      </div>
                      <p className="text-[11px] text-slate-300">
                        Paste this 1-line script inside your website&apos;s <code className="font-mono">&lt;head&gt;</code> or Next.js layout (cookie-free, respects privacy, never exposes your secret <code className="font-mono text-sky-300">tw_live_</code> backend key).
                      </p>
                      <code className="block mt-1.5 rounded bg-[#070b14] border border-slate-400/20 px-2.5 py-1.5 text-[11px] font-mono text-emerald-300 overflow-x-auto">
                        {trackerScriptTag}
                      </code>
                    </div>
                    <button
                      type="button"
                      onClick={() => copyText(trackerScriptTag, "tracker-tag")}
                      className="px-3 py-1.5 rounded-md bg-teal-600 hover:bg-teal-500 text-xs font-semibold text-white inline-flex items-center gap-1.5 shrink-0 self-start lg:self-center cursor-pointer"
                    >
                      <Copy className="w-3.5 h-3.5" />
                      {copiedId === "tracker-tag" ? "Copied Script" : "Copy Script"}
                    </button>
                  </div>

                  {analyticsLoading && !analyticsData ? (
                    <div className="rounded-xl border border-slate-400/15 bg-[#0d1322] p-10 text-center text-xs text-slate-400">
                      Loading website traffic &amp; engagement metrics...
                    </div>
                  ) : (
                    <>
                      {/* 5 Visitor & Engagement KPIs */}
                      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-3.5">
                        <div className="rounded-xl border border-emerald-500/30 bg-[#0d1322] p-4">
                          <div className="text-[11px] text-emerald-300 font-medium flex items-center gap-1.5">
                            <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
                            Live Now (5m)
                          </div>
                          <div className="text-2xl font-bold text-white tabular mt-1">
                            {analyticsData?.summary.liveVisitors5m ?? 0}
                          </div>
                          <div className="text-[11px] text-slate-400 mt-0.5">active visitor(s)</div>
                        </div>

                        <div className="rounded-xl border border-sky-500/30 bg-[#0d1322] p-4">
                          <div className="text-[11px] text-sky-300 font-medium">Today (24h)</div>
                          <div className="text-2xl font-bold text-white tabular mt-1">
                            {analyticsData?.summary.todayVisitors ?? 0}
                          </div>
                          <div className="text-[11px] text-slate-400 mt-0.5 tabular">
                            {analyticsData?.summary.todayViews ?? 0} pageview(s)
                          </div>
                        </div>

                        <div className="rounded-xl border border-indigo-500/30 bg-[#0d1322] p-4">
                          <div className="text-[11px] text-indigo-300 font-medium">This Week (7d)</div>
                          <div className="text-2xl font-bold text-white tabular mt-1">
                            {analyticsData?.summary.weekVisitors ?? 0}
                          </div>
                          <div className="text-[11px] text-slate-400 mt-0.5 tabular">
                            {analyticsData?.summary.weekViews ?? 0} pageview(s)
                          </div>
                        </div>

                        <div className="rounded-xl border border-violet-500/30 bg-[#0d1322] p-4">
                          <div className="text-[11px] text-violet-300 font-medium">This Month (30d)</div>
                          <div className="text-2xl font-bold text-white tabular mt-1">
                            {analyticsData?.summary.monthVisitors ?? 0}
                          </div>
                          <div className="text-[11px] text-slate-400 mt-0.5 tabular">
                            {analyticsData?.summary.monthViews ?? 0} pageview(s)
                          </div>
                        </div>

                        <div className="rounded-xl border border-amber-500/30 bg-[#0d1322] p-4 col-span-2 sm:col-span-1">
                          <div className="text-[11px] text-amber-300 font-medium flex items-center gap-1.5">
                            <Clock className="w-3.5 h-3.5" />
                            Avg Time Spent
                          </div>
                          <div className="text-2xl font-bold text-white tabular mt-1">
                            {formatDuration(analyticsData?.summary.avgDurationMs ?? 0)}
                          </div>
                          <div className="text-[11px] text-slate-400 mt-0.5 tabular">
                            {analyticsData?.summary.bounceRatePct ?? 0}% single-page bounce
                          </div>
                        </div>
                      </div>

                      {/* Visitor Trend Chart */}
                      <section className="rounded-xl border border-slate-400/15 bg-[#0d1322] p-4 space-y-3">
                        <div className="flex items-center justify-between gap-2">
                          <h2 className="text-xs font-semibold text-white">
                            Visitors &amp; Pageviews Trend ({analyticsRange})
                          </h2>
                          <span className="text-[11px] text-slate-400 tabular">
                            {analyticsData?.summary.rangeVisitors ?? 0} unique ·{" "}
                            {analyticsData?.summary.rangeViews ?? 0} total views
                          </span>
                        </div>
                        {(() => {
                          const pts = analyticsData?.series ?? [];
                          const maxVal = Math.max(1, ...pts.map((p) => p.views));
                          return (
                            <div className="h-44 flex items-end gap-1 pt-4 border-t border-slate-400/10 overflow-x-auto">
                              {pts.map((pt) => {
                                const viewH = Math.max(4, Math.round((pt.views / maxVal) * 100));
                                const visH = Math.max(
                                  pt.visitors > 0 ? 4 : 0,
                                  Math.round((pt.visitors / maxVal) * 100)
                                );
                                return (
                                  <div
                                    key={pt.key}
                                    title={`${pt.label}: ${pt.visitors} visitor(s), ${pt.views} view(s), avg ${formatDuration(pt.avgDurationMs)}`}
                                    className="flex-1 min-w-[10px] h-full flex flex-col justify-end items-center group"
                                  >
                                    <div className="w-full max-w-[18px] h-full flex items-end justify-center gap-0.5">
                                      <div
                                        style={{ height: `${pt.views > 0 ? viewH : 2}%` }}
                                        className={`w-1/2 rounded-t transition-all ${
                                          pt.views > 0 ? "bg-sky-500/70 group-hover:bg-sky-400" : "bg-slate-800/70"
                                        }`}
                                      />
                                      <div
                                        style={{ height: `${pt.visitors > 0 ? visH : 2}%` }}
                                        className={`w-1/2 rounded-t transition-all ${
                                          pt.visitors > 0 ? "bg-emerald-400 group-hover:bg-emerald-300" : "bg-slate-800/70"
                                        }`}
                                      />
                                    </div>
                                    <span className="text-[9px] text-slate-500 mt-1 truncate max-w-full">
                                      {pts.length <= 14 || pts.indexOf(pt) % 5 === 0 ? pt.label : ""}
                                    </span>
                                  </div>
                                );
                              })}
                            </div>
                          );
                        })()}
                        <div className="flex items-center gap-4 text-[11px] text-slate-400">
                          <span className="inline-flex items-center gap-1.5">
                            <span className="w-2.5 h-2.5 rounded-sm bg-sky-500/70" /> Pageviews
                          </span>
                          <span className="inline-flex items-center gap-1.5">
                            <span className="w-2.5 h-2.5 rounded-sm bg-emerald-400" /> Unique Visitors
                          </span>
                        </div>
                      </section>

                      {/* Where Users Spend Time + Sources & Devices */}
                      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
                        <section className="lg:col-span-7 rounded-xl border border-slate-400/15 bg-[#0d1322] overflow-hidden">
                          <div className="px-4 py-3 border-b border-slate-400/15 bg-[#11192c] flex items-center justify-between">
                            <h2 className="text-xs font-semibold text-white flex items-center gap-2">
                              <Clock className="w-3.5 h-3.5 text-amber-400" />
                              Where Users Spend Time (Pages &amp; Avg Duration)
                            </h2>
                            <span className="text-[11px] text-slate-400">
                              {analyticsData?.topPages.length ?? 0} routes
                            </span>
                          </div>
                          {(analyticsData?.topPages.length ?? 0) === 0 ? (
                            <div className="p-8 text-center text-xs text-slate-400">
                              No visitor activity recorded yet. Embed the tracker script above or click{" "}
                              <strong>Simulate Sample Traffic</strong>.
                            </div>
                          ) : (
                            <div tabIndex={0} role="region" aria-label="Top pages by time spent" className="table-wrapper border-0 rounded-none">
                              <table className="sg-table">
                                <thead>
                                  <tr>
                                    <th>Page Route</th>
                                    <th>Views</th>
                                    <th>Unique</th>
                                    <th>Avg Time</th>
                                    <th>Traffic Share</th>
                                  </tr>
                                </thead>
                                <tbody>
                                  {analyticsData?.topPages.map((pg) => (
                                    <tr key={pg.path}>
                                      <th className="font-mono text-xs text-sky-300">{pg.path}</th>
                                      <td data-label="Views" className="tabular font-semibold text-white">
                                        {pg.views}
                                      </td>
                                      <td data-label="Unique" className="tabular text-slate-300">
                                        {pg.uniqueVisitors}
                                      </td>
                                      <td data-label="Avg Time" className="tabular font-medium text-emerald-300">
                                        {formatDuration(pg.avgDurationMs)}
                                      </td>
                                      <td data-label="Share" className="w-36">
                                        <div className="flex items-center gap-2">
                                          <div className="flex-1 h-1.5 rounded-full bg-slate-800 overflow-hidden">
                                            <div
                                              style={{ width: `${Math.max(4, pg.sharePct)}%` }}
                                              className="h-full rounded-full bg-gradient-to-r from-teal-400 to-sky-400"
                                            />
                                          </div>
                                          <span className="text-[11px] tabular text-slate-400 w-8 text-right">
                                            {pg.sharePct}%
                                          </span>
                                        </div>
                                      </td>
                                    </tr>
                                  ))}
                                </tbody>
                              </table>
                            </div>
                          )}
                        </section>

                        <div className="lg:col-span-5 space-y-6">
                          {/* Top Referrers */}
                          <section className="rounded-xl border border-slate-400/15 bg-[#0d1322] overflow-hidden">
                            <div className="px-4 py-3 border-b border-slate-400/15 bg-[#11192c] flex items-center gap-2">
                              <Globe className="w-3.5 h-3.5 text-sky-400" />
                              <h2 className="text-xs font-semibold text-white">Top Traffic Sources</h2>
                            </div>
                            <div className="divide-y divide-slate-400/10">
                              {(analyticsData?.topReferrers.length ?? 0) === 0 ? (
                                <div className="p-5 text-xs text-slate-400 text-center">No referrer data yet.</div>
                              ) : (
                                analyticsData?.topReferrers.map((rf) => (
                                  <div key={rf.referrer} className="px-4 py-2.5 flex items-center justify-between gap-2 text-xs">
                                    <span className="font-mono text-slate-200 truncate">{rf.referrer}</span>
                                    <span className="tabular text-slate-300 shrink-0">
                                      {rf.visitors} visitors · <span className="text-sky-300">{rf.sharePct}%</span>
                                    </span>
                                  </div>
                                ))
                              )}
                            </div>
                          </section>

                          {/* Devices & Browsers */}
                          <section className="rounded-xl border border-slate-400/15 bg-[#0d1322] overflow-hidden">
                            <div className="px-4 py-3 border-b border-slate-400/15 bg-[#11192c] flex items-center gap-2">
                              <Monitor className="w-3.5 h-3.5 text-indigo-400" />
                              <h2 className="text-xs font-semibold text-white">Devices &amp; Browsers</h2>
                            </div>
                            <div className="p-4 space-y-3 text-xs">
                              <div className="space-y-1.5">
                                <div className="text-[11px] uppercase tracking-wider text-slate-400">Devices</div>
                                {(analyticsData?.devices.length ?? 0) === 0 ? (
                                  <div className="text-slate-500">No data yet.</div>
                                ) : (
                                  analyticsData?.devices.map((d) => (
                                    <div key={d.device} className="flex items-center justify-between gap-2">
                                      <span className="capitalize text-slate-200">{d.device}</span>
                                      <span className="tabular text-slate-300">
                                        {d.views} ({d.sharePct}%)
                                      </span>
                                    </div>
                                  ))
                                )}
                              </div>
                              <div className="border-t border-slate-400/10 pt-3 space-y-1.5">
                                <div className="text-[11px] uppercase tracking-wider text-slate-400">Browsers</div>
                                {(analyticsData?.browsers.length ?? 0) === 0 ? (
                                  <div className="text-slate-500">No data yet.</div>
                                ) : (
                                  analyticsData?.browsers.map((b) => (
                                    <div key={b.browser} className="flex items-center justify-between gap-2">
                                      <span className="text-slate-200">{b.browser}</span>
                                      <span className="tabular text-slate-300">
                                        {b.views} ({b.sharePct}%)
                                      </span>
                                    </div>
                                  ))
                                )}
                              </div>
                            </div>
                          </section>
                        </div>
                      </div>
                    </>
                  )}
                </div>
              )}

              {/* VIEW: CAPACITY & LOAD TESTING */}
              {activeView === "capacity" && (
                <div className="space-y-6">
                  <div>
                    <h1 className="text-base font-semibold text-white flex items-center gap-2">
                      <Gauge className="w-4 h-4 text-cyan-400" />
                      Website Capacity &amp; Load Benchmark
                    </h1>
                    <p className="text-xs text-slate-400">
                      Measure max requests/sec, p95 latency degradation, CDN caching, and how many
                      concurrent browsing users{" "}
                      <span className="text-sky-300 font-mono">{currentAsset.hostname}</span> can
                      handle safely.
                    </p>
                  </div>

                  {/* Privacy Lock Notice if Unverified */}
                  {!currentAsset.verified_at && (
                    <div className="rounded-xl border border-amber-500/30 bg-amber-500/[0.08] px-4 py-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                      <div className="text-xs space-y-1">
                        <div className="font-semibold text-amber-200 flex items-center gap-1.5">
                          <Lock className="w-3.5 h-3.5" />
                          Verify Ownership Before Running Cloud Capacity Tests
                        </div>
                        <p className="text-slate-300">
                          Built-in cloud load tests only target owner-verified websites to prevent
                          unauthorized traffic stress. Verify via SDK header, meta tag, DNS, or
                          run the Local CLI Runner below.
                        </p>
                      </div>
                      <button
                        type="button"
                        disabled={verifying}
                        onClick={handleVerifyDomain}
                        className="px-3 py-1.5 rounded-md border border-amber-400/35 bg-amber-500/15 hover:bg-amber-500/25 text-xs font-medium text-amber-200 shrink-0 cursor-pointer"
                      >
                        {verifying ? "Checking..." : "Verify Ownership"}
                      </button>
                    </div>
                  )}

                  {/* Latest Run Summary Cards */}
                  {(() => {
                    const latest = loadTestRuns[0];
                    let parsedStages: LoadTestStageRow[] = [];
                    if (latest?.stages_json) {
                      try {
                        parsedStages = JSON.parse(latest.stages_json) as LoadTestStageRow[];
                      } catch {
                        parsedStages = [];
                      }
                    }
                    const okRate =
                      latest && latest.total_requests > 0
                        ? Math.round((latest.success_count / latest.total_requests) * 100)
                        : 100;

                    return (
                      <>
                        {latest && (
                          <div className="space-y-4">
                            <div className="grid grid-cols-2 sm:grid-cols-5 gap-3.5">
                              <div className="rounded-xl border border-cyan-500/30 bg-[#0d1322] p-4">
                                <div className="text-[11px] text-cyan-300 font-medium">
                                  Est. Active Users
                                </div>
                                <div className="text-2xl font-bold text-white tabular mt-1">
                                  ~{latest.estimated_users.toLocaleString()}
                                </div>
                                <div className="text-[11px] text-slate-400 mt-0.5">
                                  concurrent visitors
                                </div>
                              </div>
                              <div className="rounded-xl border border-emerald-500/30 bg-[#0d1322] p-4">
                                <div className="text-[11px] text-emerald-300 font-medium">
                                  Max Sustainable RPS
                                </div>
                                <div className="text-2xl font-bold text-white tabular mt-1">
                                  {latest.max_rps}
                                </div>
                                <div className="text-[11px] text-slate-400 mt-0.5">
                                  requests / second
                                </div>
                              </div>
                              <div className="rounded-xl border border-amber-500/30 bg-[#0d1322] p-4">
                                <div className="text-[11px] text-amber-300 font-medium">
                                  p95 Latency
                                </div>
                                <div className="text-2xl font-bold text-white tabular mt-1">
                                  {latest.p95_ms}ms
                                </div>
                                <div className="text-[11px] text-slate-400 mt-0.5 tabular">
                                  p50 {latest.p50_ms}ms · p99 {latest.p99_ms}ms
                                </div>
                              </div>
                              <div className="rounded-xl border border-sky-500/30 bg-[#0d1322] p-4">
                                <div className="text-[11px] text-sky-300 font-medium">
                                  Success Rate
                                </div>
                                <div className="text-2xl font-bold text-white tabular mt-1">
                                  {okRate}%
                                </div>
                                <div className="text-[11px] text-slate-400 mt-0.5 tabular">
                                  {latest.rate_limited_count} 429s · {latest.blocked_count ?? 0} WAF · {latest.error_count} err
                                </div>
                              </div>
                              <div className="rounded-xl border border-violet-500/30 bg-[#0d1322] p-4 col-span-2 sm:col-span-1">
                                <div className="text-[11px] text-violet-300 font-medium">
                                  Edge Cache Hits
                                </div>
                                <div className="text-2xl font-bold text-white tabular mt-1">
                                  {latest.cache_hit_ratio}%
                                </div>
                                <div className="text-[11px] text-slate-400 mt-0.5">
                                  CDN/cache responses
                                </div>
                              </div>
                            </div>

                            {latest.status_note && (
                              <div className="rounded-xl border border-cyan-500/25 bg-cyan-500/[0.06] px-4 py-3 text-xs text-cyan-100 flex items-start gap-2.5">
                                <Zap className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
                                <div>
                                  <span className="font-semibold text-cyan-300">
                                    Capacity Diagnosis:{" "}
                                  </span>
                                  {latest.status_note}
                                </div>
                              </div>
                            )}

                            {parsedStages.length > 0 && (
                              <section className="rounded-xl border border-slate-400/15 bg-[#0d1322] p-4 space-y-3">
                                <div className="flex items-center justify-between">
                                  <h2 className="text-xs font-semibold text-white">
                                    Step-Ramp Concurrency Curve ({latest.target_path})
                                  </h2>
                                  <span className="text-[11px] text-slate-400">
                                    Peak tested: {latest.peak_concurrency} workers
                                  </span>
                                </div>
                                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
                                  {parsedStages.map((st, idx) => (
                                    <div
                                      key={idx}
                                      className={`rounded-lg border p-3 space-y-1.5 text-xs ${
                                        st.haltedByCircuitBreaker
                                          ? "border-rose-500/40 bg-rose-500/10"
                                          : "border-slate-400/15 bg-[#070b14]"
                                      }`}
                                    >
                                      <div className="flex items-center justify-between">
                                        <span className="font-semibold text-white">
                                          {st.concurrency} Concurrent
                                        </span>
                                        <span className="font-mono text-emerald-300 tabular">
                                          {st.rps} req/s
                                        </span>
                                      </div>
                                      <div className="text-[11px] text-slate-300 tabular">
                                        p50 {st.p50Ms}ms · p95 {st.p95Ms}ms
                                      </div>
                                      <div className="text-[11px] text-slate-400 tabular">
                                        {st.successCount}/{st.requests} ok
                                        {st.rateLimitedCount > 0 ? ` · ${st.rateLimitedCount} 429s` : ""}
                                        {(st.blockedCount ?? 0) > 0 ? ` · ${st.blockedCount} WAF` : ""}
                                        {st.errorCount > 0 ? ` · ${st.errorCount} err` : ""}
                                      </div>
                                      {st.haltedByCircuitBreaker && (
                                        <div className="text-[10px] font-semibold text-rose-300">
                                          Auto-stopped (threshold reached)
                                        </div>
                                      )}
                                    </div>
                                  ))}
                                </div>
                              </section>
                            )}
                          </div>
                        )}

                        {/* Safe Cloud Benchmark Form */}
                        <form
                          onSubmit={handleRunLoadTest}
                          className="rounded-xl border border-slate-400/15 bg-[#0d1322] p-4 space-y-3"
                        >
                          <div className="flex items-center justify-between gap-2 border-b border-slate-400/15 pb-3">
                            <div className="text-xs font-semibold text-white flex items-center gap-2">
                              <Play className="w-3.5 h-3.5 text-cyan-400" />
                              1-Click Cloud Step-Ramp Check (Safe Circuit-Broken Probe)
                            </div>
                            <span className="text-[11px] text-slate-400">
                              Auto-stops if 5xx &ge; 15% or p95 &ge; 2.5s
                            </span>
                          </div>
                          <div className="grid grid-cols-1 sm:grid-cols-12 gap-3 items-end">
                            <div className="sm:col-span-5">
                              <label
                                htmlFor="load-test-path"
                                className="block text-xs font-medium text-slate-300 mb-1"
                              >
                                Target Route Path
                              </label>
                              <input
                                id="load-test-path"
                                type="text"
                                value={loadTestPath}
                                onChange={(e) => setLoadTestPath(e.target.value)}
                                placeholder="/"
                                className="w-full rounded-md border border-slate-400/20 bg-[#070b14] px-3 py-1.5 text-xs font-mono text-white"
                              />
                            </div>
                            <div className="sm:col-span-4">
                              <label
                                htmlFor="load-max-conc"
                                className="block text-xs font-medium text-slate-300 mb-1"
                              >
                                Peak Concurrency Profile
                              </label>
                              <select
                                id="load-max-conc"
                                value={loadMaxConc}
                                onChange={(e) =>
                                  setLoadMaxConc(Number(e.target.value) as 15 | 30 | 50)
                                }
                                className="w-full rounded-md border border-slate-400/20 bg-[#070b14] px-3 py-1.5 text-xs text-white"
                              >
                                <option value={15}>Light Check (up to 15 workers / 70 req)</option>
                                <option value={30}>Standard Check (up to 30 workers / 130 req)</option>
                                <option value={50}>Stress Check (up to 50 workers / 200 req)</option>
                              </select>
                            </div>
                            <div className="sm:col-span-3">
                              <button
                                type="submit"
                                disabled={runningLoadTest || !currentAsset.verified_at}
                                className="w-full py-1.5 px-3 rounded-md bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-xs font-semibold text-white cursor-pointer"
                              >
                                {runningLoadTest ? "Running Ramp..." : "Run Safe Capacity Test"}
                              </button>
                            </div>
                          </div>
                        </form>

                        {/* High-Scale CLI Runner (500 - 10,000+ Virtual Users) */}
                        <section className="rounded-xl border border-slate-400/15 bg-[#0d1322] overflow-hidden">
                          <div className="px-4 py-3 border-b border-slate-400/15 bg-[#11192c] flex flex-wrap items-center justify-between gap-3">
                            <div>
                              <h2 className="text-xs font-semibold text-white">
                                High-Scale Stress Runner (500 – 5,000+ Virtual Users)
                              </h2>
                              <p className="text-[11px] text-slate-400">
                                Run from your own machine or CI/CD — automatically syncs results to
                                this dashboard via <code className="font-mono text-sky-300">POST /api/v1/benchmark</code>.
                              </p>
                            </div>
                            <div className="flex flex-wrap items-center gap-2">
                              <select
                                aria-label="Virtual user count"
                                value={cliVirtualUsers}
                                onChange={(e) =>
                                  setCliVirtualUsers(Number(e.target.value) as 500 | 1000 | 2500 | 5000)
                                }
                                className="rounded border border-slate-400/20 bg-[#070b14] px-2 py-1 text-xs text-white"
                              >
                                <option value={500}>500 Users</option>
                                <option value={1000}>1,000 Users</option>
                                <option value={2500}>2,500 Users</option>
                                <option value={5000}>5,000 Users</option>
                              </select>
                              <div className="flex rounded bg-[#070b14] border border-slate-400/20 p-0.5 text-xs">
                                <button
                                  type="button"
                                  onClick={() => setCliRunnerTab("node")}
                                  className={`px-2 py-0.5 rounded cursor-pointer ${
                                    cliRunnerTab === "node" ? "bg-blue-600 text-white" : "text-slate-300"
                                  }`}
                                >
                                  Node.js
                                </button>
                                <button
                                  type="button"
                                  onClick={() => setCliRunnerTab("k6")}
                                  className={`px-2 py-0.5 rounded cursor-pointer ${
                                    cliRunnerTab === "k6" ? "bg-blue-600 text-white" : "text-slate-300"
                                  }`}
                                >
                                  k6
                                </button>
                              </div>
                              <button
                                type="button"
                                onClick={() => copyText(activeLoadSnippet, "load-cli-snippet")}
                                className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-sky-400/35 bg-sky-500/15 text-xs text-sky-200 cursor-pointer"
                              >
                                <Copy className="w-3 h-3" />
                                {copiedId === "load-cli-snippet" ? "Copied" : "Copy Script"}
                              </button>
                            </div>
                          </div>
                          <pre className="p-4 text-xs font-mono text-slate-200 bg-[#070b14] whitespace-pre-wrap break-all">
                            {activeLoadSnippet}
                          </pre>
                        </section>

                        {/* Benchmark Run History Table */}
                        <section className="rounded-xl border border-slate-400/15 bg-[#0d1322] overflow-hidden">
                          <div className="px-4 py-3 border-b border-slate-400/15 bg-[#11192c] flex items-center justify-between">
                            <h2 className="text-xs font-semibold text-white">
                              Capacity Benchmark History ({loadTestRuns.length})
                            </h2>
                          </div>
                          {loadTestRuns.length === 0 ? (
                            <div className="p-8 text-center text-xs text-slate-400">
                              No benchmark runs recorded yet. Run a Safe Cloud Step-Ramp test or
                              upload a CLI runner report above.
                            </div>
                          ) : (
                            <div tabIndex={0} role="region" aria-label="Capacity test runs" className="table-wrapper border-0 rounded-none">
                              <table className="sg-table">
                                <thead>
                                  <tr>
                                    <th>Source</th>
                                    <th>Route</th>
                                    <th>Est. Users</th>
                                    <th>Max RPS</th>
                                    <th>p95</th>
                                    <th>Success</th>
                                    <th>Run Time</th>
                                  </tr>
                                </thead>
                                <tbody>
                                  {loadTestRuns.map((run) => (
                                    <tr key={run.id}>
                                      <th>
                                        <span
                                          className={`px-2 py-0.5 rounded text-[10px] border uppercase ${
                                            run.source === "cloud_ramp"
                                              ? "border-cyan-500/30 bg-cyan-500/15 text-cyan-300"
                                              : "border-violet-500/30 bg-violet-500/15 text-violet-300"
                                          }`}
                                        >
                                          {run.source === "cloud_ramp" ? "Cloud Ramp" : "CLI Runner"}
                                        </span>
                                      </th>
                                      <td data-label="Route" className="font-mono text-xs text-sky-300">
                                        {run.target_path}
                                      </td>
                                      <td data-label="Est. Users" className="font-bold text-white tabular">
                                        ~{run.estimated_users.toLocaleString()}
                                      </td>
                                      <td data-label="Max RPS" className="font-mono text-emerald-300 tabular">
                                        {run.max_rps} /s
                                      </td>
                                      <td data-label="p95" className="tabular text-slate-200">
                                        {run.p95_ms}ms
                                      </td>
                                      <td data-label="Success" className="tabular text-slate-300">
                                        {run.success_count}/{run.total_requests}
                                      </td>
                                      <td data-label="Run Time" className="text-xs text-slate-400 tabular">
                                        {formatTime(run.created_at)}
                                      </td>
                                    </tr>
                                  ))}
                                </tbody>
                              </table>
                            </div>
                          )}
                        </section>
                      </>
                    );
                  })()}
                </div>
              )}

              {/* VIEW: API & SETTINGS */}
              {activeView === "connect" && (
                <div className="space-y-6">
                  <div>
                    <h1 className="text-base font-semibold text-white">
                      API Keys, Website Tracker &amp; Asset Settings
                    </h1>
                    <p className="text-xs text-slate-400">
                      Secret <code className="font-mono text-sky-300">tw_live_...</code> backend keys for
                      security telemetry + browser-safe{" "}
                      <code className="font-mono text-teal-300">tw_trk_...</code> token for visitor analytics.
                    </p>
                  </div>

                  {/* Backend Security API Keys */}
                  <section className="rounded-xl border border-slate-400/15 bg-[#0d1322] overflow-hidden">
                    <div className="px-4 py-3 border-b border-slate-400/15 bg-[#11192c] flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                      <div>
                        <h2 className="text-xs font-semibold text-white">
                          Backend Security API Keys (<code className="font-mono text-sky-300">TRACEWARD_API_KEY</code>)
                        </h2>
                        <p className="text-[11px] text-slate-400">
                          Server-only key (<code className="font-mono text-sky-300">tw_live_...</code>) · Header:{" "}
                          <code className="font-mono text-slate-200">x-api-key</code> · SHA-256 hashed at rest
                        </p>
                      </div>
                      <form onSubmit={handleCreateKey} className="flex items-center gap-2">
                        <input
                          id="new-api-key-name"
                          name="newApiKeyName"
                          type="text"
                          value={newKeyName}
                          onChange={(e) => setNewKeyName(e.target.value)}
                          placeholder="Key label (e.g. Production API)"
                          maxLength={60}
                          className="w-44 rounded-md border border-slate-400/20 bg-[#070b14] px-2.5 py-1.5 text-xs text-white placeholder-slate-500"
                        />
                        <button
                          type="submit"
                          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-blue-600 hover:bg-blue-500 text-xs font-semibold text-white shrink-0 cursor-pointer"
                        >
                          <Plus className="w-3.5 h-3.5" />
                          Generate Key
                        </button>
                      </form>
                    </div>
                    <div className="divide-y divide-slate-400/10">
                      {assetDetail?.apiKeys.map((k) => (
                        <div
                          key={k.id}
                          className="px-4 py-3 flex items-center justify-between gap-3"
                        >
                          <div>
                            <div className="text-xs font-medium text-slate-100">{k.name}</div>
                            <div className="text-[11px] font-mono tabular text-slate-400">
                              {k.key_prefix}•••••••• · Last used: {formatTime(k.last_used_at)}
                            </div>
                          </div>
                          {k.revoked_at ? (
                            <span className="text-xs text-rose-400">Revoked</span>
                          ) : (
                            <button
                              type="button"
                              onClick={() => handleRevokeKey(k.id)}
                              className="px-2.5 py-1 rounded border border-rose-500/30 text-xs text-rose-300 hover:bg-rose-500/10 cursor-pointer"
                            >
                              Revoke
                            </button>
                          )}
                        </div>
                      ))}
                    </div>
                  </section>

                  {/* Frontend Visitor Tracker Key */}
                  <section className="rounded-xl border border-teal-500/25 bg-[#0d1322] p-4 space-y-2.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <h2 className="text-xs font-semibold text-white">
                          Public Website Tracker Key (<code className="font-mono text-teal-300">{trackerTokenHint}</code>)
                        </h2>
                        <p className="text-[11px] text-slate-400">
                          Safe for client HTML &amp; Next.js layouts — measures daily/weekly/monthly visitors &amp; time spent per page.
                        </p>
                      </div>
                      <button
                        type="button"
                        onClick={() => copyText(trackerScriptTag, "tracker-settings-tag")}
                        className="px-3 py-1.5 rounded-md border border-teal-400/35 bg-teal-500/15 hover:bg-teal-500/25 text-xs font-medium text-teal-200 inline-flex items-center gap-1.5 cursor-pointer"
                      >
                        <Copy className="w-3.5 h-3.5" />
                        {copiedId === "tracker-settings-tag" ? "Copied Script" : "Copy <script>"}
                      </button>
                    </div>
                    <pre className="rounded-md border border-slate-400/20 bg-[#070b14] p-3 text-xs font-mono text-emerald-300 overflow-x-auto">
                      {trackerScriptTag}
                    </pre>
                  </section>

                  {/* SDK & cURL Tabs */}
                  <section className="rounded-xl border border-slate-400/15 bg-[#0d1322] overflow-hidden">
                    <div className="px-4 py-2.5 border-b border-slate-400/15 bg-[#11192c] flex items-center justify-between gap-2">
                      <div className="flex items-center gap-1 flex-wrap">
                        <button
                          type="button"
                          onClick={() => setSnippetTab("nextjs")}
                          className={`px-2.5 py-1 rounded text-xs cursor-pointer ${
                            snippetTab === "nextjs"
                              ? "bg-blue-600 text-white font-medium"
                              : "text-slate-300 hover:text-white"
                          }`}
                        >
                          Next.js Helper
                        </button>
                        <button
                          type="button"
                          onClick={() => setSnippetTab("express")}
                          className={`px-2.5 py-1 rounded text-xs cursor-pointer ${
                            snippetTab === "express"
                              ? "bg-blue-600 text-white font-medium"
                              : "text-slate-300 hover:text-white"
                          }`}
                        >
                          Express Middleware
                        </button>
                        <button
                          type="button"
                          onClick={() => setSnippetTab("curl")}
                          className={`px-2.5 py-1 rounded text-xs cursor-pointer ${
                            snippetTab === "curl"
                              ? "bg-blue-600 text-white font-medium"
                              : "text-slate-300 hover:text-white"
                          }`}
                        >
                          cURL
                        </button>
                      </div>
                      <button
                        type="button"
                        onClick={() => copyText(activeSnippet, `snippet-${snippetTab}`)}
                        className="text-xs text-sky-300 hover:text-white inline-flex items-center gap-1 cursor-pointer"
                      >
                        <Copy className="w-3 h-3" />
                        {copiedId === `snippet-${snippetTab}` ? "Copied" : "Copy"}
                      </button>
                    </div>
                    <pre className="p-4 text-xs text-slate-200 bg-[#070b14] font-mono whitespace-pre-wrap break-all">
                      {activeSnippet}
                    </pre>
                  </section>

                  {/* Asset Settings & Thresholds */}
                  <form
                    onSubmit={handleSaveSettings}
                    className="rounded-xl border border-slate-400/15 bg-[#0d1322] p-4 space-y-4"
                  >
                    <div className="flex items-center gap-2 text-xs font-semibold text-white border-b border-slate-400/15 pb-3">
                      <Settings className="w-3.5 h-3.5 text-indigo-400" />
                      Asset Settings, Scheduled Scans &amp; Detection Thresholds
                    </div>

                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                      <div>
                        <label
                          htmlFor="edit-asset-name"
                          className="block text-xs font-medium text-slate-300 mb-1"
                        >
                          Display Name
                        </label>
                        <input
                          id="edit-asset-name"
                          name="editAssetName"
                          type="text"
                          required
                          minLength={2}
                          maxLength={80}
                          value={editName}
                          onChange={(e) => setEditName(e.target.value)}
                          className="w-full rounded-md border border-slate-400/20 bg-[#070b14] px-3 py-1.5 text-xs text-white"
                        />
                      </div>

                      <div>
                        <label
                          htmlFor="edit-asset-stack"
                          className="block text-xs font-medium text-slate-300 mb-1"
                        >
                          Primary Stack
                        </label>
                        <select
                          id="edit-asset-stack"
                          name="editAssetStack"
                          value={editStack}
                          onChange={(e) => setEditStack(e.target.value)}
                          className="w-full rounded-md border border-slate-400/20 bg-[#070b14] px-3 py-1.5 text-xs text-white"
                        >
                          <option value="Next.js">Next.js</option>
                          <option value="Express">Express</option>
                          <option value="Nginx">Nginx</option>
                          <option value="WordPress">WordPress</option>
                          <option value="Cloudflare">Cloudflare</option>
                          <option value="Generic">Generic</option>
                        </select>
                      </div>

                      <div>
                        <label
                          htmlFor="edit-scan-interval"
                          className="block text-xs font-medium text-slate-300 mb-1"
                        >
                          Automated Posture Scan Schedule
                        </label>
                        <select
                          id="edit-scan-interval"
                          name="editScanInterval"
                          value={editScanInterval}
                          onChange={(e) => setEditScanInterval(Number(e.target.value))}
                          className="w-full rounded-md border border-slate-400/20 bg-[#070b14] px-3 py-1.5 text-xs text-white"
                        >
                          <option value={0}>Manual only</option>
                          <option value={1}>Every 1 hour</option>
                          <option value={6}>Every 6 hours</option>
                          <option value={24}>Every 24 hours</option>
                        </select>
                      </div>

                      <div>
                        <label
                          htmlFor="edit-bf-threshold"
                          className="block text-xs font-medium text-slate-300 mb-1"
                        >
                          Brute-Force Threshold (failed logins / 5m)
                        </label>
                        <input
                          id="edit-bf-threshold"
                          name="editBfThreshold"
                          type="number"
                          min={3}
                          max={50}
                          value={editBfThreshold}
                          onChange={(e) => setEditBfThreshold(Number(e.target.value))}
                          className="w-full rounded-md border border-slate-400/20 bg-[#070b14] px-3 py-1.5 text-xs text-white tabular"
                        />
                      </div>
                    </div>

                    <div>
                      <label
                        htmlFor="edit-asset-webhook"
                        className="block text-xs font-medium text-slate-300 mb-1"
                      >
                        Alert Webhook URL (Discord, Slack, or Signed Custom Endpoint)
                      </label>
                      <div className="flex flex-col sm:flex-row gap-2">
                        <input
                          id="edit-asset-webhook"
                          name="editAssetWebhook"
                          type="url"
                          value={editWebhook}
                          onChange={(e) => setEditWebhook(e.target.value)}
                          placeholder="https://discord.com/api/webhooks/... or https://hooks.slack.com/..."
                          className="flex-1 rounded-md border border-slate-400/20 bg-[#070b14] px-3 py-1.5 text-xs text-white"
                        />
                        {currentAsset.webhook_url && (
                          <button
                            type="button"
                            disabled={testingWebhook}
                            onClick={handleTestWebhook}
                            className="px-3 py-1.5 rounded-md border border-sky-400/35 bg-sky-500/10 hover:bg-sky-500/20 text-xs font-medium text-sky-200 shrink-0 cursor-pointer"
                          >
                            {testingWebhook ? "Sending..." : "Test Webhook"}
                          </button>
                        )}
                      </div>
                    </div>

                    {/* Public README Badge & Shareable Scorecard */}
                    <div className="rounded-lg border border-slate-400/15 bg-[#070b14] p-3.5 space-y-3">
                      <div className="text-[11px] font-semibold uppercase tracking-wider text-sky-300">
                        Public Security Badge &amp; Client Scorecard
                      </div>
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                        <label
                          htmlFor="edit-badge-enabled"
                          className="flex items-center gap-2 text-slate-200 cursor-pointer"
                        >
                          <input
                            id="edit-badge-enabled"
                            name="editBadgeEnabled"
                            type="checkbox"
                            checked={editBadgeEnabled}
                            onChange={(e) => setEditBadgeEnabled(e.target.checked)}
                          />
                          Enable embeddable README SVG badge
                        </label>
                        <label
                          htmlFor="edit-share-report"
                          className="flex items-center gap-2 text-slate-200 cursor-pointer"
                        >
                          <input
                            id="edit-share-report"
                            name="editShareReport"
                            type="checkbox"
                            checked={editShareReport}
                            onChange={(e) => setEditShareReport(e.target.checked)}
                          />
                          Enable read-only Client Scorecard URL
                        </label>
                      </div>

                      {Boolean(currentAsset.badge_enabled) && (
                        <div className="pt-2 border-t border-slate-400/10 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                          <code className="text-[11px] font-mono text-emerald-300 truncate">
                            {`![TraceWard](${origin}/api/badge/${currentAsset.id})`}
                          </code>
                          <button
                            type="button"
                            onClick={() =>
                              copyText(
                                `![TraceWard](${origin}/api/badge/${currentAsset.id})`,
                                "badge-md"
                              )
                            }
                            className="px-2.5 py-1 rounded border border-slate-400/20 hover:bg-white/[0.06] text-xs text-slate-200 inline-flex items-center gap-1 shrink-0 cursor-pointer"
                          >
                            <Copy className="w-3 h-3" />
                            {copiedId === "badge-md" ? "Copied" : "Copy Markdown"}
                          </button>
                        </div>
                      )}

                      {currentAsset.public_report_token && (
                        <div className="pt-2 border-t border-slate-400/10 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                          <code className="text-[11px] font-mono text-sky-300 truncate">
                            {`${origin}/report/${currentAsset.public_report_token}`}
                          </code>
                          <button
                            type="button"
                            onClick={() =>
                              copyText(
                                `${origin}/report/${currentAsset.public_report_token}`,
                                "report-url"
                              )
                            }
                            className="px-2.5 py-1 rounded border border-slate-400/20 hover:bg-white/[0.06] text-xs text-slate-200 inline-flex items-center gap-1 shrink-0 cursor-pointer"
                          >
                            <Copy className="w-3 h-3" />
                            {copiedId === "report-url" ? "Copied" : "Copy Scorecard"}
                          </button>
                        </div>
                      )}
                    </div>

                    {currentAsset.webhook_secret && (
                      <div className="rounded-lg border border-slate-400/15 bg-[#070b14] p-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                        <div className="min-w-0 space-y-0.5">
                          <div className="text-[11px] font-medium text-slate-300 flex items-center gap-1.5">
                            <KeyRound className="w-3 h-3 text-sky-400" />
                            Webhook Signing Secret (HMAC-SHA256)
                          </div>
                          <div className="text-[11px] text-slate-400">
                            Verify <code className="font-mono text-sky-300">X-TraceWard-Signature</code>{" "}
                            (<code className="font-mono">t=&lt;ts&gt;,v1=&lt;hmac&gt;</code>)
                          </div>
                          <code className="block text-[11px] font-mono text-emerald-300 truncate">
                            {currentAsset.webhook_secret}
                          </code>
                        </div>
                        <button
                          type="button"
                          onClick={() => copyText(currentAsset.webhook_secret ?? "", "wh-secret")}
                          className="px-2.5 py-1 rounded border border-slate-400/20 hover:bg-white/[0.06] text-xs text-slate-200 inline-flex items-center gap-1 shrink-0 cursor-pointer"
                        >
                          <Copy className="w-3 h-3" />
                          {copiedId === "wh-secret" ? "Copied" : "Copy"}
                        </button>
                      </div>
                    )}

                    <div className="flex justify-end">
                      <button
                        type="submit"
                        disabled={savingSettings}
                        className="px-4 py-1.5 rounded-md bg-blue-600 hover:bg-blue-500 text-xs font-semibold text-white cursor-pointer"
                      >
                        {savingSettings ? "Saving..." : "Save Settings"}
                      </button>
                    </div>
                  </form>

                  {/* Workspace Team Members */}
                  <section className="rounded-xl border border-slate-400/15 bg-[#0d1322] p-4 space-y-4">
                    <div className="flex items-center justify-between border-b border-slate-400/15 pb-3">
                      <div className="flex items-center gap-2 text-xs font-semibold text-white">
                        <Users className="w-3.5 h-3.5 text-sky-400" />
                        Workspace Team Members ({members.length})
                      </div>
                      <span className="text-[11px] text-slate-400 uppercase tracking-wider">
                        Your role: <strong className="text-sky-300">{initialUser.role}</strong>
                      </span>
                    </div>

                    <div className="divide-y divide-slate-400/10 rounded-lg border border-slate-400/15 bg-[#070b14]">
                      {members.length === 0 ? (
                        <div className="p-4 text-xs text-slate-400 text-center">
                          Loading workspace members...
                        </div>
                      ) : (
                        members.map((m) => (
                          <div
                            key={m.user_id}
                            className="px-3.5 py-2.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs"
                          >
                            <div className="min-w-0">
                              <div className="font-medium text-white truncate">
                                {m.name}{" "}
                                <span className="text-slate-400 font-normal font-mono">
                                  ({m.email})
                                </span>
                              </div>
                              <div className="text-[11px] text-slate-500 tabular">
                                Joined {formatTime(m.created_at)} · Last login {formatTime(m.last_login_at)}
                              </div>
                            </div>
                            <div className="flex items-center gap-2 shrink-0">
                              {initialUser.role === "owner" && m.role !== "owner" ? (
                                <select
                                  aria-label={`Role for ${m.email}`}
                                  disabled={memberBusy}
                                  value={m.role}
                                  onChange={(e) =>
                                    handleUpdateMemberRole(
                                      m.user_id,
                                      e.target.value as "admin" | "viewer"
                                    )
                                  }
                                  className="rounded border border-slate-400/20 bg-[#0d1322] px-2 py-1 text-[11px] text-white"
                                >
                                  <option value="admin">admin</option>
                                  <option value="viewer">viewer</option>
                                </select>
                              ) : (
                                <span className="px-2 py-0.5 rounded border border-sky-500/30 bg-sky-500/10 text-[10px] uppercase text-sky-300">
                                  {m.role}
                                </span>
                              )}
                              {(initialUser.role === "owner" || initialUser.role === "admin") &&
                                m.role !== "owner" &&
                                m.user_id !== initialUser.id && (
                                  <button
                                    type="button"
                                    disabled={memberBusy}
                                    onClick={() => handleRemoveMember(m.user_id)}
                                    className="px-2 py-1 rounded border border-rose-500/30 text-[11px] text-rose-300 hover:bg-rose-500/10 cursor-pointer"
                                  >
                                    Remove
                                  </button>
                                )}
                            </div>
                          </div>
                        ))
                      )}
                    </div>

                    {(initialUser.role === "owner" || initialUser.role === "admin") && (
                      <form
                        onSubmit={handleAddMember}
                        className="grid grid-cols-1 sm:grid-cols-12 gap-2.5 pt-2 border-t border-slate-400/15"
                      >
                        <input
                          type="email"
                          required
                          placeholder="teammate@company.com"
                          value={inviteEmail}
                          onChange={(e) => setInviteEmail(e.target.value)}
                          className="sm:col-span-4 rounded-md border border-slate-400/20 bg-[#070b14] px-3 py-1.5 text-xs text-white"
                        />
                        <input
                          type="text"
                          placeholder="Name (optional)"
                          value={inviteName}
                          onChange={(e) => setInviteName(e.target.value)}
                          className="sm:col-span-3 rounded-md border border-slate-400/20 bg-[#070b14] px-3 py-1.5 text-xs text-white"
                        />
                        <input
                          type="password"
                          minLength={8}
                          placeholder="Initial password (new user)"
                          value={invitePassword}
                          onChange={(e) => setInvitePassword(e.target.value)}
                          className="sm:col-span-2 rounded-md border border-slate-400/20 bg-[#070b14] px-3 py-1.5 text-xs text-white"
                        />
                        <select
                          aria-label="New member role"
                          value={inviteRole}
                          onChange={(e) => setInviteRole(e.target.value as "admin" | "viewer")}
                          className="sm:col-span-1 rounded-md border border-slate-400/20 bg-[#070b14] px-2 py-1.5 text-xs text-white"
                        >
                          <option value="viewer">viewer</option>
                          <option value="admin">admin</option>
                        </select>
                        <button
                          type="submit"
                          disabled={memberBusy}
                          className="sm:col-span-2 px-3 py-1.5 rounded-md bg-blue-600 hover:bg-blue-500 text-xs font-semibold text-white inline-flex items-center justify-center gap-1 cursor-pointer"
                        >
                          <Plus className="w-3.5 h-3.5" />
                          Add Member
                        </button>
                      </form>
                    )}
                  </section>
                </div>
              )}

              {/* VIEW: ALERT OUTBOX */}
              {activeView === "outbox" && (
                <div className="space-y-4">
                  <div>
                    <h1 className="text-base font-semibold text-white">Alert Outbox</h1>
                    <p className="text-xs text-slate-400">
                      Audit trail of in-app notifications, email previews, and outbound webhook
                      deliveries across your workspace.
                    </p>
                  </div>

                  {outbox.length === 0 ? (
                    <div className="rounded-xl border border-slate-400/15 bg-[#0d1322] p-8 text-center text-xs text-slate-400">
                      No alerts dispatched yet.
                    </div>
                  ) : (
                    <div className="rounded-xl border border-slate-400/15 bg-[#0d1322] divide-y divide-slate-400/10">
                      {outbox.map((alert) => (
                        <div key={alert.id} className="p-4 space-y-1.5">
                          <div className="flex items-start justify-between gap-3">
                            <div className="flex items-center gap-2 flex-wrap min-w-0 flex-1">
                              <span
                                className={`px-2 py-0.5 rounded text-[10px] border uppercase shrink-0 ${
                                  SEVERITY_PILL[alert.severity] ?? SEVERITY_PILL.info
                                }`}
                              >
                                {alert.severity}
                              </span>
                              <span className="px-2 py-0.5 rounded bg-sky-500/15 border border-sky-500/25 text-[10px] uppercase text-sky-300 shrink-0">
                                {alert.channel}
                              </span>
                              <span className="text-xs font-semibold text-white truncate min-w-0">
                                {alert.title}
                              </span>
                            </div>
                            <div className="flex items-center gap-2 shrink-0">
                              <span className="text-[11px] font-mono tabular text-slate-400 whitespace-nowrap">
                                {alert.delivery_status} · {formatTime(alert.created_at)}
                              </span>
                              {alert.channel === "webhook" && alert.delivery_status === "failed" && (
                                <button
                                  type="button"
                                  disabled={retryingAlertId === alert.id}
                                  onClick={() => handleRetryWebhook(alert.id)}
                                  className="px-2 py-0.5 rounded border border-amber-500/35 bg-amber-500/15 hover:bg-amber-500/25 text-[11px] font-medium text-amber-200 inline-flex items-center gap-1 cursor-pointer"
                                >
                                  <RefreshCw className="w-3 h-3" />
                                  {retryingAlertId === alert.id ? "Retrying..." : "Retry"}
                                </button>
                              )}
                            </div>
                          </div>
                          <p className="text-xs text-slate-300 whitespace-pre-line break-words">
                            {alert.body}
                          </p>
                          {alert.error_message && (
                            <div className="text-[11px] text-rose-400">
                              Delivery error: {alert.error_message}
                            </div>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </>
          )}
        </main>
      </div>

      {/* Add Asset Modal */}
      <ModalDialog
        open={addModalOpen}
        onClose={closeAddModal}
        title="Connect Website or App"
      >
        <form onSubmit={handleCreateAsset} className="space-y-4">
          <div>
            <label
              htmlFor="new-asset-name"
              className="block text-xs font-medium text-slate-300 mb-1.5"
            >
              Display Name
            </label>
            <input
              id="new-asset-name"
              name="name"
              type="text"
              autoComplete="off"
              required
              autoFocus
              minLength={2}
              maxLength={80}
              value={newAssetName}
              onChange={(e) => setNewAssetName(e.target.value)}
              placeholder="Production Storefront"
              className="w-full rounded-md border border-slate-400/20 bg-[#070b14] px-3 py-2 text-sm text-white"
            />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label
                htmlFor="new-asset-type"
                className="block text-xs font-medium text-slate-300 mb-1.5"
              >
                Type
              </label>
              <select
                id="new-asset-type"
                name="assetType"
                value={newAssetType}
                onChange={(e) => setNewAssetType(e.target.value as "website" | "api")}
                className="w-full rounded-md border border-slate-400/20 bg-[#070b14] px-3 py-2 text-sm text-white"
              >
                <option value="website">Website</option>
                <option value="api">Backend / API</option>
              </select>
            </div>
            <div>
              <label
                htmlFor="new-asset-stack"
                className="block text-xs font-medium text-slate-300 mb-1.5"
              >
                Primary Stack
              </label>
              <select
                id="new-asset-stack"
                name="stackType"
                value={newAssetStack}
                onChange={(e) => setNewAssetStack(e.target.value)}
                className="w-full rounded-md border border-slate-400/20 bg-[#070b14] px-3 py-2 text-sm text-white"
              >
                <option value="Next.js">Next.js</option>
                <option value="Express">Express</option>
                <option value="Nginx">Nginx</option>
                <option value="WordPress">WordPress</option>
                <option value="Cloudflare">Cloudflare</option>
                <option value="Generic">Generic</option>
              </select>
            </div>
          </div>

          <div>
            <label
              htmlFor="new-asset-url"
              className="block text-xs font-medium text-slate-300 mb-1.5"
            >
              Website or App URL
            </label>
            <input
              id="new-asset-url"
              name="baseUrl"
              type="text"
              inputMode="url"
              autoComplete="url"
              required
              value={newAssetUrl}
              onChange={(e) => setNewAssetUrl(e.target.value)}
              placeholder="https://example.com"
              className="w-full rounded-md border border-slate-400/20 bg-[#070b14] px-3 py-2 text-sm text-white"
            />
            <p className="text-[11px] text-slate-400 mt-1">
              External scans enforce strict SSRF protection and only probe public hosts.
            </p>
          </div>

          <div>
            <label
              htmlFor="new-asset-webhook"
              className="block text-xs font-medium text-slate-300 mb-1.5"
            >
              Alert Webhook URL <span className="text-slate-500">(optional)</span>
            </label>
            <input
              id="new-asset-webhook"
              name="webhookUrl"
              type="url"
              autoComplete="off"
              value={newAssetWebhook}
              onChange={(e) => setNewAssetWebhook(e.target.value)}
              placeholder="https://hooks.example.com/..."
              className="w-full rounded-md border border-slate-400/20 bg-[#070b14] px-3 py-2 text-sm text-white"
            />
          </div>

          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={closeAddModal}
              className="px-4 py-2 rounded-md border border-slate-400/20 text-xs font-medium text-slate-300 hover:bg-white/[0.06] cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={creatingAsset}
              className="px-4 py-2 rounded-md bg-blue-600 hover:bg-blue-500 text-xs font-semibold text-white cursor-pointer"
            >
              {creatingAsset ? "Connecting..." : "Create & Generate API Key"}
            </button>
          </div>
        </form>
      </ModalDialog>

      {/* Interactive Fix Guide Modal */}
      <ModalDialog
        open={Boolean(activeGuide)}
        onClose={closeFixGuide}
        title={activeGuide?.guide.title ?? "Fix Guide"}
      >
        {activeGuide && selectedGuideSnippet && (
          <div className="space-y-4">
            <p className="text-xs text-slate-300 leading-relaxed">{activeGuide.guide.summary}</p>

            <div className="rounded-md border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-amber-200">
              <strong>Why it matters:</strong> {activeGuide.guide.whyItMatters}
            </div>

            <div className="space-y-2">
              <div className="flex items-center justify-between gap-2 flex-wrap">
                <div className="flex items-center gap-1 flex-wrap">
                  {activeGuideSnippets.map(([stackKey]) => (
                    <button
                      key={stackKey}
                      type="button"
                      onClick={() => setGuideStackTab(stackKey)}
                      className={`px-2 py-1 rounded text-[11px] cursor-pointer ${
                        guideStackTab === stackKey
                          ? "bg-blue-600 text-white font-medium"
                          : "text-slate-400 hover:text-white"
                      }`}
                    >
                      {stackKey}
                    </button>
                  ))}
                </div>
                <button
                  type="button"
                  onClick={() => copyText(selectedGuideSnippet.code, "fix-snippet")}
                  className="text-xs text-sky-300 hover:text-white inline-flex items-center gap-1 cursor-pointer"
                >
                  <Copy className="w-3 h-3" />
                  {copiedId === "fix-snippet" ? "Copied" : "Copy"}
                </button>
              </div>
              <div className="text-[11px] font-mono text-slate-400">
                {selectedGuideSnippet.label}
              </div>
              <pre className="rounded-md border border-slate-400/15 bg-[#070b14] p-3.5 text-xs text-slate-200 overflow-x-auto font-mono">
                {selectedGuideSnippet.code}
              </pre>
            </div>

            <div className="space-y-1.5">
              <div className="text-xs font-semibold text-white">Verification Steps</div>
              <ul className="list-disc list-inside space-y-1 text-xs text-slate-300">
                {activeGuide.guide.verifySteps.map((step, idx) => (
                  <li key={idx}>{step}</li>
                ))}
              </ul>
            </div>

            <div className="flex justify-end pt-2">
              <button
                type="button"
                onClick={closeFixGuide}
                className="px-4 py-1.5 rounded-md border border-slate-400/20 hover:bg-white/[0.06] text-xs font-medium text-slate-200 cursor-pointer"
              >
                Close
              </button>
            </div>
          </div>
        )}
      </ModalDialog>
    </div>
  );
}
