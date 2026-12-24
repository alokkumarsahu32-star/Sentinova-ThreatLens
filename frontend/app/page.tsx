"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";

function ShieldIcon({ size = 24 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none">
      <path
        d="M12 2.8 20 6v5.7c0 5-3.4 8.1-8 9.8-4.6-1.7-8-4.8-8-9.8V6l8-3.2Z"
        stroke="currentColor"
        strokeWidth="1.5"
      />
      <path
        d="m8.5 12 2.2 2.2 4.8-5"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

function LockIcon() {
  return (
    <svg width="16" height="16" viewBox="0 0 24 24" fill="none">
      <rect x="4" y="10" width="16" height="11" rx="2" stroke="currentColor" strokeWidth="1.6" />
      <path d="M8 10V7a4 4 0 0 1 8 0v3" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" />
    </svg>
  );
}

export default function LoginPage() {
  const router = useRouter();

  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [message, setMessage] = useState("");

  
const [loading, setLoading] = useState(false);
const [messageType, setMessageType] = useState<"error" | "success">("error");

async function handleLogin(e: React.FormEvent<HTMLFormElement>) {
  e.preventDefault();

  setLoading(true);
  setMessage("");

  try {
    const response = await fetch("/api/v1/auth/login", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ email, password }),
    });

    const data = await response.json();

    if (!response.ok) {
      throw new Error(data.detail || "Login failed. Please try again.");
    }

    sessionStorage.setItem("threatlens_access_token", data.access_token);
    router.replace("/dashboard");

    setMessageType("success");
    setMessage("Authentication successful. Your session is active.");
    setPassword("");
  } catch (error) {
    setMessageType("error");
    setMessage(
      error instanceof Error
        ? error.message
        : "Unable to connect to the authentication server."
    );
  } finally {
    setLoading(false);
  }
}


  return (
    <main className="relative min-h-screen overflow-hidden bg-[#070d18] text-white">
      <div className="cyber-grid pointer-events-none absolute inset-0 opacity-70" />
      <div className="pointer-events-none absolute -left-40 top-10 h-96 w-96 rounded-full bg-cyan-500/[0.07] blur-[120px]" />
      <div className="pointer-events-none absolute -right-40 bottom-0 h-96 w-96 rounded-full bg-blue-600/[0.08] blur-[120px]" />

      <div className="relative mx-auto flex min-h-screen w-full max-w-[1440px] flex-col px-5 py-6 sm:px-10 lg:px-16">
        <header className="flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="flex h-11 w-11 items-center justify-center rounded-xl border border-cyan-400/25 bg-cyan-400/[0.08] text-cyan-300 accent-glow">
              <ShieldIcon size={27} />
            </div>
            <div>
              <p className="text-sm font-bold tracking-[0.19em] text-white">
                SENTINOVA
              </p>
              <p className="mt-0.5 text-[9px] font-semibold tracking-[0.34em] text-cyan-400">
                SECURITY SYSTEMS
              </p>
            </div>
          </div>

          <div className="hidden items-center gap-2 rounded-full border border-slate-700/70 bg-slate-900/50 px-3 py-2 sm:flex">
            <span className="h-1.5 w-1.5 rounded-full bg-cyan-400" />
            <span className="text-[10px] font-medium tracking-[0.13em] text-slate-400">
              THREAT INTELLIGENCE PLATFORM
            </span>
          </div>
        </header>

        <section className="grid flex-1 items-center gap-14 py-14 lg:grid-cols-[1.1fr_0.9fr] lg:gap-20 lg:py-10">
          <div className="relative hidden lg:block">
            <div className="mb-8 inline-flex items-center gap-2 rounded-full border border-cyan-400/20 bg-cyan-400/[0.06] px-3 py-2">
              <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-cyan-400" />
              <span className="text-[10px] font-semibold tracking-[0.2em] text-cyan-300">
                INTELLIGENCE. VISIBILITY. CONTROL.
              </span>
            </div>

            <h1 className="max-w-xl text-5xl font-semibold leading-[1.15] tracking-tight xl:text-6xl">
              See the threats.
              <span className="mt-2 block bg-gradient-to-r from-cyan-300 via-sky-400 to-blue-500 bg-clip-text text-transparent">
                Understand the risk.
              </span>
              <span className="mt-2 block text-slate-100">
                Stay prepared.
              </span>
            </h1>

            <p className="mt-7 max-w-lg text-[15px] leading-8 text-slate-400">
              A unified cyber threat intelligence workspace for monitoring
              indicators, investigating suspicious activity and supporting
              security operations.
            </p>

            <div className="relative mt-14 max-w-lg overflow-hidden rounded-2xl border border-slate-700/70 bg-[#0b1626]/80 p-6">
              <div className="absolute -right-12 -top-12 h-40 w-40 rounded-full border border-cyan-400/10" />
              <div className="absolute -right-6 -top-6 h-28 w-28 rounded-full border border-cyan-400/10" />

              <div className="relative flex items-center justify-between">
                <div>
                  <p className="text-[10px] font-semibold tracking-[0.2em] text-slate-500">
                    PLATFORM CAPABILITIES
                  </p>
                  <p className="mt-2 text-sm font-semibold text-slate-200">
                    Threat intelligence operations
                  </p>
                </div>
                <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-cyan-400/10 text-cyan-300">
                  <ShieldIcon size={23} />
                </div>
              </div>

              <div className="relative mt-7 grid grid-cols-3 gap-3">
                {[
                  ["01", "Indicators"],
                  ["02", "Investigation"],
                  ["03", "Intelligence"],
                ].map(([number, label]) => (
                  <div key={number} className="rounded-xl border border-slate-700/70 bg-slate-900/60 p-3">
                    <p className="text-xs font-bold text-cyan-400">{number}</p>
                    <p className="mt-2 text-xs text-slate-300">{label}</p>
                  </div>
                ))}
              </div>
            </div>

            <p className="mt-8 text-[10px] tracking-[0.2em] text-slate-600">
              BUILT FOR SECURITY TEAMS · SENTINOVA THREATLENS
            </p>
          </div>

          <div className="mx-auto w-full max-w-[440px]">
            <div className="glass-panel rounded-2xl p-7 sm:p-10">
              <div className="mb-8 lg:hidden">
                <p className="text-xs font-semibold tracking-[0.2em] text-cyan-400">
                  SENTINOVA THREATLENS
                </p>
              </div>

              <div className="mb-8">
                <div className="mb-5 flex h-12 w-12 items-center justify-center rounded-xl border border-cyan-400/20 bg-cyan-400/[0.08] text-cyan-300">
                  <LockIcon />
                </div>
                <p className="text-[10px] font-bold tracking-[0.23em] text-cyan-400">
                  AUTHENTICATED ACCESS
                </p>
                <h2 className="mt-3 text-3xl font-semibold tracking-tight">
                  Welcome back
                </h2>
                <p className="mt-2 text-sm leading-6 text-slate-400">
                  Sign in to continue to your security workspace.
                </p>
              </div>

              <form onSubmit={handleLogin} className="space-y-5">
                <div>
                  <label htmlFor="email" className="mb-2 block text-xs font-medium text-slate-300">
                    Work email
                  </label>
                  <input
                    id="email"
                    type="email"
                    autoComplete="username"
                    required
                    value={email}
                    onChange={(e) => {
                      setEmail(e.target.value);
                      setMessage("");
                    }}
                    placeholder="name@company.com"
                    className="w-full rounded-lg border border-slate-700/80 bg-[#080f1c] px-4 py-3.5 text-sm text-white transition placeholder:text-slate-600 hover:border-slate-600 focus:border-cyan-400 focus:outline-none focus:ring-2 focus:ring-cyan-400/10"
                  />
                </div>

                <div>
                  <div className="mb-2 flex items-center justify-between">
                    <label htmlFor="password" className="text-xs font-medium text-slate-300">
                      Password
                    </label>
                    <span className="text-[10px] text-slate-500">
                      Authorized users only
                    </span>
                  </div>
                  <div className="relative">
                    <input
                      id="password"
                      type={showPassword ? "text" : "password"}
                      autoComplete="current-password"
                      required
                      value={password}
                      onChange={(e) => {
                        setPassword(e.target.value);
                        setMessage("");
                      }}
                      placeholder="Enter your password"
                      className="w-full rounded-lg border border-slate-700/80 bg-[#080f1c] px-4 py-3.5 pr-16 text-sm text-white transition placeholder:text-slate-600 hover:border-slate-600 focus:border-cyan-400 focus:outline-none focus:ring-2 focus:ring-cyan-400/10"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword(!showPassword)}
                      className="absolute right-4 top-1/2 -translate-y-1/2 text-[11px] font-semibold text-cyan-400 hover:text-cyan-300"
                    >
                      {showPassword ? "HIDE" : "SHOW"}
                    </button>
                  </div>
                </div>

                {message && (
  <p
    role="status"
    className={`rounded-lg border px-3 py-3 text-xs leading-5 ${
      messageType === "success"
        ? "border-emerald-400/20 bg-emerald-400/[0.06] text-emerald-300"
        : "border-red-400/20 bg-red-400/[0.06] text-red-300"
    }`}
  >
    {message}
  </p>
)}

                <button
                  disabled={loading}
                  type="submit"
                  className="group flex w-full items-center justify-center gap-3 rounded-lg bg-gradient-to-r from-cyan-400 to-sky-500 py-3.5 text-sm font-bold text-[#06111c] shadow-lg shadow-cyan-950/30 transition hover:brightness-110 active:scale-[0.99]"
                >
                  {loading ? "Authenticating..." : "Sign in to ThreatLens"}
                  <span className="transition-transform group-hover:translate-x-1">→</span>
                </button>
              </form>

              <div className="mt-7 flex items-center justify-center gap-2 border-t border-slate-700/70 pt-6">
                <ShieldIcon size={15} />
                <p className="text-[10px] tracking-wide text-slate-500">
                  Restricted access · Authorized personnel only
                </p>
              </div>
            </div>

            <p className="mt-5 text-center text-[10px] tracking-wide text-slate-600">
              SENTINOVA SECURITY SYSTEMS · THREATLENS
            </p>
          </div>
        </section>

        <footer className="flex flex-col items-center justify-between gap-3 border-t border-slate-800/70 py-5 text-[10px] text-slate-600 sm:flex-row">
          <p>© 2026 SENTINOVA SECURITY SYSTEMS</p>
          <p>CYBER THREAT INTELLIGENCE PLATFORM</p>
        </footer>
      </div>
    </main>
  );
}
