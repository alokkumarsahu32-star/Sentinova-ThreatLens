
"use client";

import { useCallback, useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import {
  Activity,
  AlertCircle,
  Bell,
  CheckCircle2,
  ChevronDown,
  CircleDot,
  Database,
  Globe,
  Hash,
  LayoutDashboard,
  LogOut,
  Menu,
  RefreshCw,
  Search,
  Server,
  Shield,
  ShieldAlert,
  SlidersHorizontal,
  X,
} from "lucide-react";

type Profile = {
  id: number;
  email: string;
  role: string;
  is_active: boolean;
};

type Indicator = {
  id: string;
  value: string;
  type: string;
  severity_score: number;
  confidence: number;
  tlp: string;
  tags: string[];
  attack_techniques: string[];
  analyst_notes: string | null;
  status: string;
  first_seen: string | null;
  last_seen: string | null;
  created_at: string;
  updated_at: string;
};

type IndicatorSource = {
  id: number;
  indicator_id: string;
  feed_id: number;
  feed_run_id: number | null;
  feed_name: string;
  feed_provider: string;
  source_ref: string | null;
  first_seen: string | null;
  last_seen: string | null;
  confidence: number | null;
  observed_at: string;
  feed_run_status: string | null;
  feed_run_started_at: string | null;
  feed_run_completed_at: string | null;
};
type ApiState = "loading" | "success" | "error" | "forbidden";

const API_BASE = "/api/v1";

const typeIcons: Record<string, typeof Globe> = {
  ip: Globe,
  domain: Globe,
  url: Globe,
  hash_md5: Hash,
  hash_sha1: Hash,
  hash_sha256: Hash,
  email: CircleDot,
  cve: ShieldAlert,
};

function formatDate(value: string | null) {
  if (!value) return "Not available";

  const date = new Date(value);

  if (Number.isNaN(date.getTime())) return "Not available";

  return date.toLocaleString("en-IN", {
    dateStyle: "medium",
    timeStyle: "short",
  });
}

function severityLabel(score: number) {
  if (score >= 80) return "Critical";
  if (score >= 60) return "High";
  if (score >= 30) return "Medium";
  return "Low";
}

function severityColor(score: number) {
  if (score >= 80) return "text-rose-400 bg-rose-400/10";
  if (score >= 60) return "text-orange-400 bg-orange-400/10";
  if (score >= 30) return "text-amber-300 bg-amber-300/10";
  return "text-emerald-400 bg-emerald-400/10";
}

export default function DashboardPage() {
  const router = useRouter();

  const [profile, setProfile] = useState<Profile | null>(null);
  const [indicators, setIndicators] = useState<Indicator[]>([]);
  const [profileState, setProfileState] = useState<ApiState>("loading");
  const [indicatorState, setIndicatorState] =
    useState<ApiState>("loading");
  const [healthState, setHealthState] = useState<ApiState>("loading");
  const [healthMessage, setHealthMessage] = useState("Checking backend");
  const [searchTerm, setSearchTerm] = useState("");
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [refreshing, setRefreshing] = useState(true);
const [selectedIndicator, setSelectedIndicator] = useState<Indicator | null>(null);
  const [indicatorSources, setIndicatorSources] = useState<IndicatorSource[]>([]);
  const [sourcesLoading, setSourcesLoading] = useState(false);
  const [sourcesError, setSourcesError] = useState(false);

  const logout = useCallback(() => {
    sessionStorage.removeItem("threatlens_access_token");
    router.replace("/");
  }, [router]);

  const handleSelectIndicator = async (indicator: Indicator) => {
    setSelectedIndicator(indicator);
    setIndicatorSources([]);
    setSourcesError(false);
    setSourcesLoading(true);

    const token = sessionStorage.getItem("threatlens_access_token");

    if (!token) {
      setSourcesLoading(false);
      logout();
      return;
    }

    try {
      const response = await fetch(
        `${API_BASE}/indicators/${indicator.id}/sources`,
        {
          headers: {
            Authorization: `Bearer ${token}`,
          },
          cache: "no-store",
        }
      );

      if (response.status === 401) {
        logout();
        return;
      }

      if (!response.ok) {
        throw new Error("Unable to load source provenance");
      }

      const data: IndicatorSource[] = await response.json();
      setIndicatorSources(data);
    } catch {
      setSourcesError(true);
    } finally {
      setSourcesLoading(false);
    }
  };
  const loadDashboard = useCallback(async () => {
    const token = sessionStorage.getItem("threatlens_access_token");

    if (!token) {
      router.replace("/");
      return;
    }

    

    const headers = {
      Authorization: `Bearer ${token}`,
    };

    try {
      const response = await fetch(`${API_BASE}/auth/me`, {
        headers,
        cache: "no-store",
      });

      if (response.status === 401 || response.status === 403) {
        logout();
        return;
      }

      if (!response.ok) {
        setProfileState("error");
        throw new Error("Unable to verify user profile");
      }

      const user: Profile = await response.json();
      setProfile(user);
      setProfileState("success");

      if (!user.is_active) {
        logout();
        return;
      }
    } catch {
      setProfileState("error");
    }

    try {
      const response = await fetch(`${API_BASE}/indicators?skip=0&limit=100`, {
         headers,
         cache: "no-store",
      });

      if (response.status === 401) {
        logout();
        return;
      }

      if (response.status === 403) {
        setIndicators([]);
        setIndicatorState("forbidden");
      } else if (!response.ok) {
        setIndicatorState("error");
      } else {
        const data: Indicator[] = await response.json();
        setIndicators(data);
        setIndicatorState("success");
      }
    } catch {
      setIndicatorState("error");
    }

    try {
      const response = await fetch("/health", {
        cache: "no-store",
      });

      if (!response.ok) {
        setHealthState("error");
        setHealthMessage("Backend unavailable");
      } else {
        const data = await response.json();
        setHealthState("success");
        setHealthMessage(data.status || "Healthy");
      }
    } catch {
      setHealthState("error");
      setHealthMessage("Backend unavailable");
    }

    setRefreshing(false);
  }, [logout, router]);

  const handleRefresh = useCallback(() => {
  setRefreshing(true);
  void loadDashboard();
}, [loadDashboard]);
const handleSaveMetadata = async () => {
  if (!selectedIndicator) return;

  const token = sessionStorage.getItem("threatlens_access_token");

  if (!token) {
    logout();
    return;
  }

  try {
    const response = await fetch(
      `${API_BASE}/indicators/${selectedIndicator.id}`,
      {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({
          tags: selectedIndicator.tags,
          attack_techniques: selectedIndicator.attack_techniques,
          analyst_notes: selectedIndicator.analyst_notes,
        }),
      },
    );

    if (response.status === 401) {
      logout();
      return;
    }

    if (response.status === 403) {
      alert("You do not have permission to update indicator metadata.");
      return;
    }

    if (!response.ok) {
      alert("Unable to save indicator metadata.");
      return;
    }

    const updatedIndicator: Indicator = await response.json();

    setIndicators((current) =>
      current.map((item) =>
        item.id === updatedIndicator.id ? updatedIndicator : item,
      ),
    );

    setSelectedIndicator(updatedIndicator);
    alert("Indicator metadata saved successfully.");
  } catch {
    alert("API connection failed. Please try again.");
  }
};

  useEffect(() => {
  void Promise.resolve().then(() => loadDashboard());
}, [loadDashboard]);

const filteredIndicators = indicators.filter((indicator) => {
    const query = searchTerm.toLowerCase();

    return (
      indicator.value.toLowerCase().includes(query) ||
      indicator.type.toLowerCase().includes(query) ||
      indicator.status.toLowerCase().includes(query)
    );
  });

  const activeCount = indicators.filter(
    (item) => item.status === "active",
  ).length;

  const criticalCount = indicators.filter(
    (item) => item.severity_score >= 80,
  ).length;

  const averageConfidence =
    indicators.length > 0
      ? Math.round(
          indicators.reduce((sum, item) => sum + item.confidence, 0) /
            indicators.length,
        )
      : 0;

  const uniqueTypes = new Set(indicators.map((item) => item.type)).size;

  if (profileState === "loading") {
    return (
      <main className="min-h-screen flex items-center justify-center">
        <div className="text-center">
          <div className="mx-auto mb-4 h-10 w-10 animate-spin rounded-full border-2 border-cyan-400/20 border-t-cyan-400" />
          <p className="text-sm text-slate-400">
            Verifying secure session...
          </p>
        </div>
      </main>
    );
  }

  if (profileState === "error" || !profile) {
    return (
      <main className="min-h-screen flex items-center justify-center p-6">
        <div className="glass-panel max-w-md rounded-2xl p-8 text-center">
          <AlertCircle className="mx-auto mb-4 text-rose-400" size={36} />
          <h1 className="text-xl font-semibold">Dashboard unavailable</h1>
          <p className="mt-2 text-sm text-slate-400">
            We could not verify your account. Check the backend connection
            and try again.
          </p>
          <button
            onClick={handleRefresh}
            className="mt-6 rounded-lg bg-cyan-400 px-5 py-2.5 text-sm font-semibold text-slate-950"
          >
            Try again
          </button>
        </div>
      </main>
    );
  }

  return (
    <main className="min-h-screen bg-[#070d18] text-slate-100">
      <div className="flex min-h-screen">
        {mobileMenuOpen && (
          <button
            aria-label="Close navigation"
            onClick={() => setMobileMenuOpen(false)}
            className="fixed inset-0 z-30 bg-black/60 lg:hidden"
          />
        )}

        <aside
          className={`fixed inset-y-0 left-0 z-40 flex w-64 flex-col border-r border-white/[0.08] bg-[#0a1423] transition-transform lg:static lg:translate-x-0 ${
            mobileMenuOpen ? "translate-x-0" : "-translate-x-full"
          }`}
        >
          <div className="flex h-20 items-center justify-between border-b border-white/[0.08] px-6">
            <div className="flex items-center gap-3">
              <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-cyan-400/20 bg-cyan-400/10">
                <Shield className="text-cyan-300" size={23} />
              </div>
              <div>
                <p className="text-sm font-bold tracking-[0.13em]">
                  SENTINOVA
                </p>
                <p className="text-[10px] tracking-[0.2em] text-cyan-400">
                  THREATLENS
                </p>
              </div>
            </div>

            <button
              aria-label="Close navigation"
              onClick={() => setMobileMenuOpen(false)}
              className="text-slate-400 lg:hidden"
            >
              <X size={20} />
            </button>
          </div>

          <div className="px-4 py-6">
            <p className="mb-3 px-3 text-[10px] font-semibold tracking-[0.2em] text-slate-500">
              WORKSPACE
            </p>

            <nav className="space-y-1">
              <div className="flex items-center gap-3 rounded-xl border border-cyan-400/15 bg-cyan-400/[0.08] px-3 py-3 text-sm font-medium text-cyan-300">
                <LayoutDashboard size={18} />
                Overview
              </div>

              <div className="flex items-center gap-3 rounded-xl px-3 py-3 text-sm text-slate-400">
                <Database size={18} />
                Threat Intelligence
              </div>

              <div className="flex items-center gap-3 rounded-xl px-3 py-3 text-sm text-slate-500">
                <Activity size={18} />
                Alerts
                <span className="ml-auto text-[9px]">API pending</span>
              </div>

              <div className="flex items-center gap-3 rounded-xl px-3 py-3 text-sm text-slate-500">
                <ShieldAlert size={18} />
                Incidents
                <span className="ml-auto text-[9px]">API pending</span>
              </div>
            </nav>

            <p className="mb-3 mt-9 px-3 text-[10px] font-semibold tracking-[0.2em] text-slate-500">
              SYSTEM
            </p>

            <div className="flex items-center gap-3 rounded-xl px-3 py-3 text-sm text-slate-400">
              <Server size={18} />
              System Status
            </div>
          </div>

          <div className="mt-auto border-t border-white/[0.08] p-4">
            <div className="mb-4 rounded-xl border border-white/[0.07] bg-white/[0.025] p-3">
              <div className="mb-2 flex items-center gap-2">
                <span
                  className={`h-2 w-2 rounded-full ${
                    healthState === "success"
                      ? "bg-emerald-400"
                      : healthState === "loading"
                        ? "animate-pulse bg-amber-400"
                        : "bg-rose-400"
                  }`}
                />
                <span className="text-xs font-medium text-slate-300">
                  API {healthMessage}
                </span>
              </div>
              <p className="text-[10px] text-slate-500">
                Backend connectivity
              </p>
            </div>

            <div className="flex items-center gap-3">
              <div className="flex h-9 w-9 items-center justify-center rounded-full bg-cyan-400/10 text-xs font-bold text-cyan-300">
                {profile.email.slice(0, 1).toUpperCase()}
              </div>
              <div className="min-w-0 flex-1">
                <p className="truncate text-xs font-medium text-slate-200">
                  {profile.email}
                </p>
                <p className="truncate text-[10px] text-slate-500">
                  {profile.role}
                </p>
              </div>
              <button
                onClick={logout}
                title="Sign out"
                className="rounded-lg p-2 text-slate-400 hover:bg-rose-400/10 hover:text-rose-300"
              >
                <LogOut size={17} />
              </button>
            </div>
          </div>
        </aside>

        <section className="min-w-0 flex-1">
          <header className="sticky top-0 z-20 flex h-20 items-center justify-between border-b border-white/[0.08] bg-[#070d18]/90 px-5 backdrop-blur-xl sm:px-8">
            <div className="flex items-center gap-3">
              <button
                aria-label="Open navigation"
                onClick={() => setMobileMenuOpen(true)}
                className="rounded-lg p-2 text-slate-300 hover:bg-white/5 lg:hidden"
              >
                <Menu size={21} />
              </button>

              <div>
                <p className="text-[10px] font-semibold tracking-[0.2em] text-cyan-400">
                  SECURITY OPERATIONS
                </p>
                <h1 className="text-lg font-semibold tracking-tight">
                  Dashboard Overview
                </h1>
              </div>
            </div>

            <div className="flex items-center gap-2 sm:gap-4">
              <div className="hidden items-center gap-2 rounded-full border border-emerald-400/15 bg-emerald-400/[0.06] px-3 py-1.5 sm:flex">
                <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
                <span className="text-[10px] font-medium text-emerald-300">
                  SESSION ACTIVE
                </span>
              </div>

              <button
                aria-label="Refresh dashboard"
                onClick={handleRefresh}
                disabled={refreshing}
                className="rounded-lg border border-white/[0.09] p-2.5 text-slate-400 transition hover:border-cyan-400/30 hover:text-cyan-300 disabled:opacity-50"
              >
                <RefreshCw
                  size={17}
                  className={refreshing ? "animate-spin" : ""}
                />
              </button>

              <button
                aria-label="Notifications"
                className="relative rounded-lg border border-white/[0.09] p-2.5 text-slate-400"
              >
                <Bell size={17} />
                <span className="absolute right-2 top-2 h-1.5 w-1.5 rounded-full bg-cyan-400" />
              </button>

              <div className="hidden items-center gap-2 border-l border-white/[0.09] pl-4 md:flex">
                <span className="text-xs text-slate-400">Role</span>
                <span className="max-w-32 truncate text-xs font-semibold text-slate-200">
                  {profile.role}
                </span>
                <ChevronDown size={14} className="text-slate-500" />
              </div>
            </div>
          </header>

          <div className="cyber-grid min-h-[calc(100vh-80px)] px-5 py-8 sm:px-8">
            <div className="mx-auto max-w-[1500px]">
              <div className="mb-8 flex flex-wrap items-end justify-between gap-4">
                <div>
                  <p className="text-sm text-slate-400">
                    Welcome back, {profile.email}
                  </p>
                  <h2 className="mt-1 text-2xl font-bold tracking-tight sm:text-3xl">
                    Threat Intelligence Center
                  </h2>
                  <p className="mt-2 text-sm text-slate-500">
                    Real-time visibility into your threat intelligence
                    environment.
                  </p>
                </div>

                <div className="flex items-center gap-2 rounded-lg border border-white/[0.08] bg-[#0d1727] px-3 py-2">
                  <Activity size={15} className="text-cyan-400" />
                  <span className="text-xs text-slate-400">
                    Live API data
                  </span>
                </div>
              </div>

              <div className="mb-8 grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
                <MetricCard
                  label="Total Indicators"
                  value={
                    indicatorState === "success"
                      ? indicators.length.toLocaleString("en-IN")
                      : "—"
                  }
                  description="Records in current API response"
                  icon={Database}
                  iconColor="text-cyan-300"
                />

                <MetricCard
                  label="Active Indicators"
                  value={
                    indicatorState === "success"
                      ? activeCount.toLocaleString("en-IN")
                      : "—"
                  }
                  description="Status: active"
                  icon={CheckCircle2}
                  iconColor="text-emerald-400"
                />

                <MetricCard
                  label="Critical Indicators"
                  value={
                    indicatorState === "success"
                      ? criticalCount.toLocaleString("en-IN")
                      : "—"
                  }
                  description="Severity score ≥ 80"
                  icon={ShieldAlert}
                  iconColor="text-rose-400"
                />

                <MetricCard
                  label="Average Confidence"
                  value={
                    indicatorState === "success"
                      ? `${averageConfidence}%`
                      : "—"
                  }
                  description={`${uniqueTypes} indicator types returned`}
                  icon={Activity}
                  iconColor="text-violet-300"
                />
              </div>

              <div className="mb-8 grid gap-4 lg:grid-cols-3">
                <div className="rounded-2xl border border-white/[0.08] bg-[#0d1727]/90 p-5 lg:col-span-2">
                  <div className="mb-5 flex items-center justify-between">
                    <div>
                      <h3 className="font-semibold">Environment Status</h3>
                      <p className="mt-1 text-xs text-slate-500">
                        Current service connectivity
                      </p>
                    </div>
                    <Server className="text-cyan-400" size={20} />
                  </div>

                  <div className="grid gap-3 sm:grid-cols-2">
                    <StatusItem
                      label="ThreatLens API"
                      value={healthMessage}
                      state={healthState}
                    />
                    <StatusItem
                      label="Authentication"
                      value={profileState === "success" ? "Verified" : "Unavailable"}
                      state={profileState}
                    />
                    <StatusItem
                      label="Indicator Service"
                      value={
                        indicatorState === "success"
                          ? "Connected"
                          : indicatorState === "forbidden"
                            ? "Access restricted"
                            : indicatorState === "loading"
                              ? "Checking"
                              : "Unavailable"
                      }
                      state={indicatorState}
                    />
                    <StatusItem
                      label="User Account"
                      value={profile.is_active ? "Active" : "Inactive"}
                      state={profile.is_active ? "success" : "error"}
                    />
                  </div>
                </div>

                <div className="rounded-2xl border border-white/[0.08] bg-[#0d1727]/90 p-5">
                  <div className="mb-4 flex items-center justify-between">
                    <h3 className="font-semibold">Account Profile</h3>
                    <Shield className="text-cyan-400" size={20} />
                  </div>

                  <p className="mb-1 text-[10px] font-semibold tracking-widest text-slate-500">
                    AUTHENTICATED USER
                  </p>
                  <p className="break-all text-sm text-slate-200">
                    {profile.email}
                  </p>

                  <div className="mt-5 border-t border-white/[0.07] pt-4">
                    <p className="mb-1 text-[10px] font-semibold tracking-widest text-slate-500">
                      ASSIGNED ROLE
                    </p>
                    <span className="inline-flex rounded-lg border border-cyan-400/15 bg-cyan-400/[0.08] px-3 py-1.5 text-xs font-medium text-cyan-300">
                      {profile.role}
                    </span>
                  </div>

                  <div className="mt-5 flex items-center gap-2 text-xs text-emerald-400">
                    <CheckCircle2 size={15} />
                    Account verified
                  </div>
                </div>
              </div>

              <div className="overflow-hidden rounded-2xl border border-white/[0.08] bg-[#0d1727]/90">
                <div className="flex flex-wrap items-center justify-between gap-4 border-b border-white/[0.07] p-5">
                  <div>
                    <h3 className="font-semibold">Threat Intelligence Indicators</h3>
                    <p className="mt-1 text-xs text-slate-500">
                      Latest records returned by the indicator API
                    </p>
                  </div>

                  <div className="flex w-full items-center gap-2 rounded-lg border border-white/[0.09] bg-[#070d18] px-3 py-2 sm:w-64">
                    <Search size={15} className="shrink-0 text-slate-500" />
                    <input
                      value={searchTerm}
                      onChange={(event) => setSearchTerm(event.target.value)}
                      placeholder="Search indicators..."
                      className="min-w-0 flex-1 bg-transparent text-xs text-slate-200 outline-none placeholder:text-slate-600"
                    />
                    <SlidersHorizontal size={14} className="text-slate-600" />
                  </div>
                </div>

                {indicatorState === "loading" && (
                  <div className="p-12 text-center text-sm text-slate-400">
                    Loading indicator records...
                  </div>
                )}

                {indicatorState === "forbidden" && (
                  <div className="p-12 text-center">
                    <ShieldAlert className="mx-auto mb-3 text-amber-400" size={30} />
                    <p className="text-sm font-medium">Access restricted</p>
                    <p className="mt-1 text-xs text-slate-500">
                      Your account does not have permission to view indicators.
                    </p>
                  </div>
                )}

                {indicatorState === "error" && (
                  <div className="p-12 text-center">
                    <AlertCircle className="mx-auto mb-3 text-rose-400" size={30} />
                    <p className="text-sm font-medium">Unable to load indicators</p>
                    <p className="mt-1 text-xs text-slate-500">
                      Check the API service and refresh the dashboard.
                    </p>
                  </div>
                )}

                {indicatorState === "success" && indicators.length === 0 && (
                  <div className="p-12 text-center">
                    <Database className="mx-auto mb-3 text-slate-600" size={30} />
                    <p className="text-sm font-medium">No indicators found</p>
                    <p className="mt-1 text-xs text-slate-500">
                      No indicator records were returned by the API.
                    </p>
                  </div>
                )}

                {indicatorState === "success" && indicators.length > 0 && (
                  <>
                    <div className="overflow-x-auto">
                      <table className="w-full min-w-[850px] text-left">
                        <thead>
                          <tr className="border-b border-white/[0.06] text-[10px] uppercase tracking-wider text-slate-500">
                            <th className="px-5 py-4 font-medium">Indicator</th>
                            <th className="px-5 py-4 font-medium">Type</th>
                            <th className="px-5 py-4 font-medium">Severity</th>
                            <th className="px-5 py-4 font-medium">Confidence</th>
                            <th className="px-5 py-4 font-medium">TLP</th>
                            <th className="px-5 py-4 font-medium">Status</th>
                            <th className="px-5 py-4 font-medium">Created</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-white/[0.05]">
                          {filteredIndicators.map((indicator) => {
                            const TypeIcon =
                              typeIcons[indicator.type] || CircleDot;

                            return (
                              <tr
                                key={indicator.id}
				onClick={() => void handleSelectIndicator(indicator)}
                                className="transition hover:bg-white/[0.025]"
                              >
                                <td className="max-w-[260px] px-5 py-4">
                                  <div className="truncate text-xs font-medium text-slate-200">
                                    {indicator.value}
                                  </div>
                                  <div className="mt-1 text-[10px] text-slate-600">
                                    {indicator.id}
                                  </div>
                                </td>
                                <td className="px-5 py-4">
                                  <span className="inline-flex items-center gap-2 text-xs text-slate-300">
                                    <TypeIcon size={14} className="text-cyan-400" />
                                    {indicator.type.replace("_", " ").toUpperCase()}
                                  </span>
                                </td>
                                <td className="px-5 py-4">
                                  <span className={`rounded-md px-2 py-1 text-[10px] font-semibold ${severityColor(indicator.severity_score)}`}>
                                    {severityLabel(indicator.severity_score)} · {indicator.severity_score}
                                  </span>
                                </td>
                                <td className="px-5 py-4 text-xs text-slate-300">
                                  {indicator.confidence}%
                                </td>
                                <td className="px-5 py-4">
                                  <span className="rounded-md border border-white/[0.08] px-2 py-1 text-[10px] uppercase text-slate-300">
                                    {indicator.tlp}
                                  </span>
                                </td>
                                <td className="px-5 py-4">
                                  <span className="text-xs text-slate-300">
                                    {indicator.status.replace("_", " ")}
                                  </span>
                                </td>
                                <td className="whitespace-nowrap px-5 py-4 text-xs text-slate-500">
                                  {formatDate(indicator.created_at)}
                                </td>
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>

                    {filteredIndicators.length === 0 && (
                      <div className="p-8 text-center text-xs text-slate-500">
                        No indicators match your search.
                      </div>
                    )}

                    <div className="border-t border-white/[0.07] px-5 py-4 text-xs text-slate-500">
                      Showing {filteredIndicators.length} of {indicators.length} records · API limit: 100
                    </div>
                  </>
                )}
              </div>
{selectedIndicator && (
  <div className="fixed inset-0 z-50 flex justify-end bg-black/70">
    <div className="h-full w-full max-w-xl overflow-y-auto border-l border-white/10 bg-[#0a1423] p-6">
      <div className="mb-6 flex items-center justify-between">
        <div>
          <h2 className="text-lg font-semibold text-white">
            Indicator Metadata
          </h2>
          <p className="mt-1 text-xs text-slate-400">
            {selectedIndicator.value}
          </p>
        </div>
        <button
          onClick={() => setSelectedIndicator(null)}
          className="rounded-lg p-2 text-slate-400 hover:bg-white/10"
        >
          <X size={20} />
        </button>
      </div>

      <label className="mb-2 block text-xs text-slate-400">
        Tags (comma separated)
      </label>
      <input
        value={selectedIndicator.tags.join(", ")}
        onChange={(event) =>
          setSelectedIndicator({
            ...selectedIndicator,
            tags: event.target.value
              .split(",")
              .map((tag) => tag.trim())
              .filter(Boolean),
          })
        }
        className="mb-5 w-full rounded-lg border border-white/10 bg-[#070d18] p-3 text-sm text-white"
      />

      <label className="mb-2 block text-xs text-slate-400">
        ATT&CK Technique IDs (comma separated)
      </label>
      <input
        value={selectedIndicator.attack_techniques.join(", ")}
        onChange={(event) =>
          setSelectedIndicator({
            ...selectedIndicator,
            attack_techniques: event.target.value
              .split(",")
              .map((item) => item.trim())
              .filter(Boolean),
          })
        }
        placeholder="T1059, T1071"
        className="mb-5 w-full rounded-lg border border-white/10 bg-[#070d18] p-3 text-sm text-white"
      />

      <label className="mb-2 block text-xs text-slate-400">
        Analyst Notes
      </label>
      <textarea
        value={selectedIndicator.analyst_notes ?? ""}
        onChange={(event) =>
          setSelectedIndicator({
            ...selectedIndicator,
            analyst_notes: event.target.value || null,
          })
        }
        rows={6}
        className="mb-6 w-full rounded-lg border border-white/10 bg-[#070d18] p-3 text-sm text-white"
        placeholder="Enter analyst observations..."
      />

      <button
        onClick={handleSaveMetadata}
        className="w-full rounded-lg bg-cyan-500 px-4 py-3 text-sm font-semibold text-slate-950 hover:bg-cyan-400"
      >
Save Metadata
      </button>

      <div className="mt-8 border-t border-white/10 pt-6">
        <h3 className="mb-4 text-sm font-semibold text-white">
          Source Provenance
        </h3>

        {sourcesLoading ? (
          <p className="text-xs text-slate-400">Loading source records...</p>
        ) : sourcesError ? (
          <p className="text-xs text-red-400">
            Unable to load source provenance.
          </p>
        ) : indicatorSources.length === 0 ? (
          <p className="text-xs text-slate-400">
            No source records available for this indicator.
          </p>
        ) : (
          <div className="space-y-3">
            {indicatorSources.map((source) => (
              <div
                key={source.id}
                className="rounded-lg border border-white/10 bg-[#070d18] p-4"
              >
                <p className="text-sm font-medium text-white">{source.feed_name}</p>
                <p className="mb-3 text-xs text-slate-400">{source.feed_provider}</p>
                <div className="space-y-2 text-xs text-slate-300">
                  <p>Status: {source.feed_run_status ?? "Unknown"}</p>
                  <p>Source reference: {source.source_ref ?? "Not available"}</p>
                  <p>Confidence: {source.confidence ?? "Not available"}</p>
                  <p>First seen: {formatDate(source.first_seen)}</p>
                  <p>Last seen: {formatDate(source.last_seen)}</p>
                  <p>Observed at: {formatDate(source.observed_at)}</p>
                  <p>Feed run started: {formatDate(source.feed_run_started_at)}</p>
                  <p>Feed run completed: {formatDate(source.feed_run_completed_at)}</p>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  </div>
)}

              <footer className="mt-8 flex flex-wrap items-center justify-between gap-3 border-t border-white/[0.07] pt-5 text-[10px] text-slate-600">
                <p>SENTINOVA THREATLENS · Cyber Threat Intelligence Platform</p>
                <p>Authenticated session · Secure workspace</p>
              </footer>
            </div>
          </div>
        </section>
      </div>
    </main>
  );
}

function MetricCard({
  label,
  value,
  description,
  icon: Icon,
  iconColor,
}: {
  label: string;
  value: string;
  description: string;
  icon: typeof Database;
  iconColor: string;
}) {
  return (
    <div className="rounded-2xl border border-white/[0.08] bg-[#0d1727]/90 p-5 transition hover:border-cyan-400/20">
      <div className="mb-5 flex items-center justify-between">
        <p className="text-xs font-medium text-slate-400">{label}</p>
        <div className="rounded-lg border border-white/[0.07] bg-white/[0.03] p-2">
          <Icon size={18} className={iconColor} />
        </div>
      </div>
      <p className="text-3xl font-bold tracking-tight">{value}</p>
      <p className="mt-2 text-[11px] text-slate-500">{description}</p>
    </div>
  );
}

function StatusItem({
  label,
  value,
  state,
}: {
  label: string;
  value: string;
  state: ApiState;
}) {
  const healthy = state === "success";
  const forbidden = state === "forbidden";

  return (
    <div className="flex items-center justify-between gap-3 rounded-xl border border-white/[0.06] bg-white/[0.02] px-4 py-3">
      <div className="flex items-center gap-2">
        <span
          className={`h-2 w-2 rounded-full ${
            healthy
              ? "bg-emerald-400"
              : forbidden
                ? "bg-amber-400"
                : state === "loading"
                  ? "animate-pulse bg-amber-400"
                  : "bg-rose-400"
          }`}
        />
        <span className="text-xs text-slate-400">{label}</span>
      </div>
      <span
        className={`text-xs font-medium ${
          healthy
            ? "text-emerald-400"
            : forbidden
              ? "text-amber-300"
              : "text-slate-400"
        }`}
      >
        {value}
      </span>
    </div>
  );
}





