"use client";

import { useState } from "react";
import type { AuthUser } from "@/lib/auth";
import { AuthScreen } from "./AuthScreen";
import { SentinelDashboard } from "./SentinelDashboard";

export function AppShell({ initialUser }: { initialUser: AuthUser | null }) {
  const [user, setUser] = useState<AuthUser | null>(initialUser);

  async function refreshUser() {
    const res = await fetch("/api/auth/me");
    if (res.ok) {
      const data = await res.json();
      setUser(data.user ?? null);
    }
  }

  if (!user) {
    return <AuthScreen onSuccess={refreshUser} />;
  }

  return <SentinelDashboard initialUser={user} onLoggedOut={() => setUser(null)} />;
}
