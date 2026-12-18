import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { useFleet } from "./fleet";
import { href, useRoute } from "./router";
import { Button } from "./components/ui";
import Overview from "./pages/Overview";
import Alerts from "./pages/Alerts";
import Topology from "./pages/Topology";
import Sites from "./pages/Sites";
import Site from "./pages/Site";
import AssetsPage from "./pages/Assets";
import Quarantine from "./pages/Quarantine";
import Overwatch from "./pages/Overwatch";
import News from "./pages/News";
import Cameras from "./pages/Cameras";
import Vlans from "./pages/Vlans";

function LoginForm({ onLogin }: { onLogin: (username: string) => void }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [otp, setOtp] = useState("");
  const [needOtp, setNeedOtp] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");
    setBusy(true);
    try {
      const resp = await fetch("/api/v1/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(needOtp ? { username, password, otp } : { username, password }),
      });
      const detail = resp.ok ? "" : String((await resp.json().catch(() => ({})))?.detail ?? "");
      if (resp.ok) onLogin(username);
      else if (resp.status === 429) setError("Too many failed attempts. Sign-in is paused for 15 minutes.");
      else if (detail === "mfa_required") { setNeedOtp(true); setError(""); }
      else if (resp.status === 403) setError(detail || "This account can't sign in yet.");
      else setError(needOtp ? "Invalid password or code." : "Invalid username or password.");
    } catch {
      setError("The hub didn't answer. Check that it's running.");
    } finally {
      setBusy(false);
    }
  };

  const field = "w-full border border-line-strong bg-canvas px-3 py-2 text-sm text-ink placeholder:text-ink-faint focus:border-accent focus:outline-none";
  return (
    <div className="flex min-h-full items-center justify-center bg-canvas px-4">
      <form onSubmit={submit} className="w-full max-w-sm border border-line bg-panel">
        <div className="border-b border-line px-6 py-4">
          <div className="text-lg font-semibold tracking-[0.2em] text-ink">AEGIS</div>
          <div className="text-xs text-ink-muted">Multi-site retail security hub</div>
        </div>
        <div className="space-y-4 px-6 py-5">
          <label className="block">
            <span className="mb-1 block text-[11px] font-semibold uppercase tracking-wider text-ink-muted">Username</span>
            <input className={field} autoComplete="username" required value={username} onChange={(e) => setUsername(e.target.value)} />
          </label>
          <label className="block">
            <span className="mb-1 block text-[11px] font-semibold uppercase tracking-wider text-ink-muted">Password</span>
            <input className={field} type="password" autoComplete="current-password" required value={password}
              onChange={(e) => setPassword(e.target.value)} />
          </label>
          {needOtp && (
            <label className="block">
              <span className="mb-1 block text-[11px] font-semibold uppercase tracking-wider text-ink-muted">Authenticator code</span>
              <input className={field} inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6}" maxLength={6}
                required autoFocus value={otp} onChange={(e) => setOtp(e.target.value.replace(/\D/g, ""))} />
            </label>
          )}
          {error && <p role="alert" className="border-l-2 border-sev-critical bg-sev-critical/10 px-3 py-2 text-sm text-ink">{error}</p>}
          <button disabled={busy} className="w-full border border-accent bg-accent-fill py-2 text-sm font-semibold text-white hover:bg-accent-fill-hover disabled:opacity-50">
            {busy ? "Signing in…" : "Sign in"}
          </button>
        </div>
        <div className="border-t border-line px-6 py-3 text-[11px] text-ink-faint">Authorised administrators only. Sign-ins are recorded in the audit log.</div>
      </form>
    </div>
  );
}

function LoadingPage() {
  // Grey blocks the shape of a page, so the layout doesn't jump when data lands
  return (
    <div aria-busy="true" aria-label="Loading fleet data" className="animate-pulse">
      <div className="mb-5 h-14 border-b border-line"><div className="h-6 w-56 bg-panel-2" /></div>
      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
        {Array.from({ length: 6 }, (_, i) => <div key={i} className="h-24 border border-line bg-panel" />)}
      </div>
      <div className="mt-4 h-24 border border-line bg-panel" />
      <div className="mt-4 h-72 border border-line bg-panel" />
    </div>
  );
}

export default function App() {
  const [user, setUser] = useState<string | null | undefined>(undefined);

  useEffect(() => {
    fetch("/api/v1/auth/me")
      .then((r) => (r.ok ? r.json() : null))
      .then((body) => setUser(body?.username ?? null))
      .catch(() => setUser(null));
  }, []);

  if (user === undefined) return <div className="min-h-full bg-canvas" />;
  if (user === null) return <LoginForm onLogin={setUser} />;
  return <Shell user={user} onLogout={() => setUser(null)} />;
}

function NavItem({ to, label, active, count, countTone }: { to: string; label: string; active: boolean; count?: number; countTone?: string }) {
  return (
    <a href={href(to)} aria-current={active ? "page" : undefined}
      className={`flex items-center justify-between border-l-2 px-4 py-2 text-sm ${
        active ? "border-accent bg-panel-2 text-ink" : "border-transparent text-ink-muted hover:bg-panel-2/60 hover:text-ink"
      }`}>
      <span>{label}</span>
      {count !== undefined && count > 0 && (
        <span className={`min-w-6 border px-1.5 text-center text-[11px] tabular-nums ${countTone ?? "border-line-strong text-ink-muted"}`}>{count}</span>
      )}
    </a>
  );
}

function NavGroup({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="mt-5">
      <div className="px-4 pb-1.5 text-[10px] font-semibold uppercase tracking-[0.16em] text-ink-faint">{title}</div>
      {children}
    </div>
  );
}

const TITLES: Record<string, string> = {
  overview: "Fleet overview",
  overwatch: "Overwatch",
  news: "Vulnerability news",
  alerts: "Fleet alerts",
  sites: "Sites",
  topology: "Site topology",
  assets: "Asset inventory",
  approvals: "Approval queue",
  quarantine: "Quarantine",
  cameras: "Cameras",
  vlans: "VLAN changes",
};

function Shell({ user, onLogout }: { user: string; onLogout: () => void }) {
  const fleet = useFleet(onLogout);
  const { path, hash } = useRoute();
  const page = path[0];
  const [navOpen, setNavOpen] = useState(false);
  const mainRef = useRef<HTMLElement>(null);
  const firstRender = useRef(true);

  // On every page change: close the phone drawer, name the tab, & move focus to the
  // page so a screen reader announces the new page instead of staying on the link
  useEffect(() => {
    setNavOpen(false);
    document.title = `${TITLES[page] ?? (page === "sites" && path[1] ? path[1] : "AEGIS")} · AEGIS`;
    if (firstRender.current) firstRender.current = false;
    else mainRef.current?.focus({ preventScroll: true });
  }, [page, path]);

  useEffect(() => {
    if (!navOpen) return;
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && setNavOpen(false);
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [navOpen]);

  const handleLogout = useCallback(async () => {
    await fetch("/api/v1/auth/logout", { method: "POST" });
    onLogout();
  }, [onLogout]);

  const critical = fleet.alerts.filter((a) => a.severity === "CRITICAL").length;

  let content: ReactNode;
  switch (page) {
    case "alerts":
      content = <Alerts key={hash} fleet={fleet} />;
      break;
    case "approvals":
      content = <AssetsPage key={hash} fleet={fleet} queue />;
      break;
    case "sites":
      content = path[1] ? <Site key={path[1]} fleet={fleet} siteId={path[1]} /> : <Sites fleet={fleet} />;
      break;
    case "assets":
      content = <AssetsPage key={hash} fleet={fleet} />;
      break;
    case "quarantine":
      content = <Quarantine key={hash} fleet={fleet} />;
      break;
    case "cameras":
      content = <Cameras key={hash} fleet={fleet} />;
      break;
    case "vlans":
      content = <Vlans key={hash} fleet={fleet} />;
      break;
    case "topology":
      content = <Topology fleet={fleet} />;
      break;
    case "overwatch":
      content = <Overwatch key={hash} />;
      break;
    case "news":
      content = <News key={hash} onLogout={onLogout} />;
      break;
    default:
      content = <Overview fleet={fleet} />;
  }

  return (
    <div className="flex min-h-full bg-canvas text-ink">
      <a href="#main" onClick={(e) => { e.preventDefault(); mainRef.current?.focus(); }}
        className="sr-only z-50 bg-accent-fill px-3 py-2 text-sm text-white focus:not-sr-only focus:fixed focus:left-2 focus:top-2">
        Skip to content
      </a>
      <aside id="sidebar" aria-label="Sidebar" className={`fixed inset-y-0 left-0 z-30 flex w-60 flex-col border-r border-line bg-panel transition-transform lg:sticky lg:top-0 lg:h-screen lg:translate-x-0 ${
        navOpen ? "translate-x-0" : "-translate-x-full"}`}>
        <div className="border-b border-line px-4 py-4">
          <div className="text-base font-semibold tracking-[0.2em]">AEGIS</div>
          <div className="text-[11px] text-ink-muted">Retail Security Operations</div>
        </div>
        <nav aria-label="Main" className="flex-1 overflow-y-auto pb-4">
          <NavGroup title="Monitor">
            <NavItem to="overview" label="Overview" active={page === "overview"} />
            <NavItem to="overwatch" label="Overwatch" active={page === "overwatch"} />
            <NavItem to="alerts" label="Fleet alerts" active={page === "alerts"} count={fleet.alerts.length}
              countTone={critical ? "border-sev-critical/70 text-sev-critical-text" : undefined} />
            <NavItem to="news" label="Vulnerability news" active={page === "news"} />
            <NavItem to="sites" label="Sites" active={page === "sites"} count={fleet.sites.length} />
            <NavItem to="topology" label="Site topology" active={page === "topology"} />
            <NavItem to="cameras" label="Cameras" active={page === "cameras"} />
          </NavGroup>
          <NavGroup title="Assets">
            <NavItem to="assets" label="Inventory" active={page === "assets"} />
            <NavItem to="approvals" label="Approval queue" active={page === "approvals"} count={fleet.pending.length}
              countTone="border-sev-medium/70 text-sev-medium" />
          </NavGroup>
          <NavGroup title="Respond">
            <NavItem to="quarantine" label="Quarantine" active={page === "quarantine"} count={fleet.quarantinePending.length}
              countTone="border-sev-high/70 text-sev-high" />
            <NavItem to="vlans" label="VLAN changes" active={page === "vlans"} count={fleet.vlanPending.length}
              countTone="border-sev-high/70 text-sev-high" />
          </NavGroup>
          <NavGroup title="Compliance">
            <a href="/api/v1/compliance/pci-exception-log" className="block px-4 py-2 text-sm text-ink-muted hover:bg-panel-2/60 hover:text-ink">
              PCI DSS 11.3.1.2 exceptions
              <span className="block text-[11px] text-ink-faint">Download CSV</span>
            </a>
          </NavGroup>
        </nav>
        <div className="border-t border-line px-4 py-3 text-xs">
          <div className="text-ink-faint">Data residency</div>
          <div className="text-ink-muted">australia-southeast1 (Sydney)</div>
        </div>
      </aside>
      {navOpen && <div className="fixed inset-0 z-20 bg-black/50 lg:hidden" onClick={() => setNavOpen(false)} aria-hidden />}

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-10 flex h-12 items-center justify-between gap-3 border-b border-line bg-canvas/95 px-4 backdrop-blur lg:px-6">
          <button className="border border-line-strong px-2 py-1 text-xs text-ink-muted lg:hidden" onClick={() => setNavOpen(true)}
            aria-label="Open navigation" aria-expanded={navOpen} aria-controls="sidebar">Menu</button>
          <div className="hidden text-xs text-ink-faint sm:block">
            {fleet.error ? (
              <span className="text-sev-high">Hub unreachable: {fleet.error}</span>
            ) : fleet.lastLoaded ? (
              <>Data as of {fleet.lastLoaded.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" })} · refreshes every 60 s</>
            ) : (
              "Loading…"
            )}
          </div>
          <div className="ml-auto flex items-center gap-2">
            <Button variant="ghost" onClick={fleet.refresh}>Refresh</Button>
            <span className="hidden border-l border-line pl-3 text-xs text-ink-muted sm:inline">Signed in as <span className="text-ink">{user}</span></span>
            <Button onClick={handleLogout}>Sign out</Button>
          </div>
        </header>
        <main id="main" ref={mainRef} tabIndex={-1} className="mx-auto w-full max-w-[1400px] flex-1 px-4 py-6 focus:outline-none lg:px-8">
          {fleet.error && (
            <div role="alert" className="mb-4 flex flex-wrap items-center justify-between gap-2 border-l-2 border-sev-high bg-sev-high/10 px-3 py-2 text-sm">
              <span>The hub didn't answer the last refresh ({fleet.error}). Figures below are from {fleet.lastLoaded ? fleet.lastLoaded.toLocaleTimeString() : "no successful load yet"}.</span>
              <Button onClick={fleet.refresh}>Try again</Button>
            </div>
          )}
          {!fleet.loaded ? <LoadingPage /> : content}
        </main>
      </div>
    </div>
  );
}
