import { useCallback, useEffect, useState } from "react";
import ReactFlow, { Background, Controls, Node, Edge } from "reactflow";
import "reactflow/dist/style.css";
import type { FleetAlertItem, PendingAsset } from "./types";

const SEVERITY_STYLE: Record<FleetAlertItem["severity"], string> = {
  CRITICAL: "bg-red-600",
  HIGH: "bg-orange-600",
  MEDIUM: "bg-amber-600",
  LOW: "bg-slate-600",
};

// The score takes the tier's colour, so a 13 no longer looks as urgent as a 98
const SCORE_STYLE: Record<FleetAlertItem["severity"], string> = {
  CRITICAL: "text-red-400",
  HIGH: "text-orange-400",
  MEDIUM: "text-amber-300",
  LOW: "text-slate-400",
};

interface SiteSummary {
  site_id: string;
  assets: number;
  pending: number;
  open_findings: number;
}

function buildTopology(sites: SiteSummary[]): { nodes: Node[]; edges: Edge[] } {
  const perRow = 8;
  const nodes: Node[] = [
    {
      id: "hub",
      position: { x: (Math.min(sites.length, perRow) * 190) / 2 - 90, y: 0 },
      data: { label: "Head Office Hub" },
      style: { background: "#1e293b", color: "#fff", borderRadius: 8 },
    },
  ];
  const edges: Edge[] = [];
  sites.forEach((site, i) => {
    const id = `site-${site.site_id}`;
    const risky = site.open_findings > 0;
    nodes.push({
      id,
      position: { x: (i % perRow) * 190, y: 130 + Math.floor(i / perRow) * 110 },
      data: { label: `${site.site_id}: ${site.assets} assets, ${site.open_findings} findings, ${site.pending} pending` },
      style: { borderColor: risky ? "#f87171" : "#475569", width: 170, fontSize: 11 },
    });
    edges.push({ id: `e-${id}`, source: "hub", target: id, label: "mTLS" }); // agents present a client certificate on port 8443
  });
  return { nodes, edges };
}

interface ApiAlert {
  id: number;
  cve_id: string;
  title: string;
  headline: string | null;
  severity: FleetAlertItem["severity"];
  composite_risk_score: number;
  in_cisa_kev: boolean;
  affected_site_ids: string[];
  status: FleetAlertItem["status"];
  requires_unverified_warning: boolean;
  ui_warning_banner: string | null;
  remediation: Remediation | null;
}

interface Remediation {
  executive_summary: string;
  remediation_steps: string[];
  cited_advisory_reference: string;
  draft_script: { script_type: string; review_banner: string; content: string } | null;
}

interface AlertFinding {
  asset_id: number;
  site_id: string;
  ip_address: string;
  hostname: string | null;
  package: string;
  installed_version: string;
  fixed_version: string | null;
  advisory_id: string | null;
}

interface ApiAsset {
  id: number;
  site_id: string;
  ip_address: string;
  mac_address: string;
  hostname: string | null;
  vlan_id: number | null;
  vendor: string | null;
  device_class: string | null;
  status: PendingAsset["status"];
}

function LoginForm({ onLogin }: { onLogin: (username: string) => void }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");
    const resp = await fetch("/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, password }),
    });
    if (resp.ok) onLogin(username);
    else setError("Invalid username or password.");
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex items-center justify-center">
      <form onSubmit={submit} className="bg-slate-900 border border-slate-800 rounded-xl p-6 w-80 space-y-3">
        <h1 className="text-lg font-semibold">AEGIS</h1>
        <input className="w-full bg-slate-800 rounded px-3 py-2 text-sm" placeholder="Username" autoComplete="username"
          value={username} onChange={(e) => setUsername(e.target.value)} />
        <input className="w-full bg-slate-800 rounded px-3 py-2 text-sm" placeholder="Password" type="password"
          autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} />
        {error && <p className="text-sm text-red-400">{error}</p>}
        <button className="w-full bg-indigo-600 hover:bg-indigo-500 rounded py-2 text-sm font-semibold">Sign in</button>
      </form>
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

  if (user === undefined) return <div className="min-h-screen bg-slate-950" />;
  if (user === null) return <LoginForm onLogin={setUser} />;
  return <Dashboard onLogout={() => setUser(null)} />;
}

function Dashboard({ onLogout }: { onLogout: () => void }) {
  const [activeTab, setActiveTab] = useState<"topology" | "triage" | "alerts">("alerts");
  const [selectedIds, setSelectedIds] = useState<number[]>([]);
  const [bulkRole, setBulkRole] = useState<string>("Store Router");

  const [pendingAssets, setPendingAssets] = useState<PendingAsset[]>([]);

  const loadPending = useCallback(async () => {
    const resp = await fetch("/api/v1/assets?status=PENDING_APPROVAL");
    if (resp.status === 401) return onLogout();
    const rows: ApiAsset[] = await resp.json();
    setPendingAssets(
      rows.map((a) => ({
        id: a.id,
        siteId: a.site_id,
        ip: a.ip_address,
        mac: a.mac_address,
        hostname: a.hostname ?? "",
        vlan: a.vlan_id,
        vendor: a.vendor ?? "Unknown vendor",
        deviceClass: a.device_class ?? "Unknown",
        status: a.status,
      })),
    );
  }, [onLogout]);

  useEffect(() => {
    loadPending();
  }, [loadPending]);

  const handleLogout = async () => {
    await fetch("/api/v1/auth/logout", { method: "POST" });
    onLogout();
  };

  const [alerts, setAlerts] = useState<FleetAlertItem[]>([]);
  const [remediations, setRemediations] = useState<Record<number, Remediation>>({});
  const [sites, setSites] = useState<SiteSummary[]>([]);
  const [openAlert, setOpenAlert] = useState<number | null>(null);
  const [alertFindings, setAlertFindings] = useState<AlertFinding[]>([]);

  const loadAlerts = useCallback(async () => {
    const resp = await fetch("/api/v1/alerts");
    if (resp.status === 401) return onLogout();
    const rows: ApiAlert[] = await resp.json();
    setRemediations(Object.fromEntries(rows.filter((a) => a.remediation).map((a) => [a.id, a.remediation!])));
    setAlerts(
      rows.map((a) => ({
        id: a.id,
        cveId: a.cve_id,
        title: a.title,
        headline: a.headline ?? a.cve_id,
        severity: a.severity,
        compositeScore: Math.round(a.composite_risk_score),
        inCisaKev: a.in_cisa_kev,
        affectedSites: a.affected_site_ids.length,
        status: a.status,
        requiresUnverifiedWarning: a.requires_unverified_warning,
        uiWarningBanner: a.ui_warning_banner ?? undefined,
      })),
    );
  }, [onLogout]);

  const loadSites = useCallback(async () => {
    const resp = await fetch("/api/v1/sites");
    if (resp.ok) setSites(await resp.json());
  }, []);

  useEffect(() => {
    loadAlerts();
    loadSites();
  }, [loadAlerts, loadSites]);

  const setAlertStatus = async (id: number, status: FleetAlertItem["status"]) => {
    await fetch(`/api/v1/alerts/${id}/status`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ status }),
    });
    await loadAlerts();
  };

  const toggleFindings = async (id: number) => {
    if (openAlert === id) return setOpenAlert(null);
    const resp = await fetch(`/api/v1/alerts/${id}/findings`);
    setAlertFindings(resp.ok ? await resp.json() : []);
    setOpenAlert(id);
  };

  const topology = buildTopology(sites);

  const handleBulkApprove = async () => {
    await fetch("/api/v1/gatekeeper/bulk-approve", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ asset_ids: selectedIds, assigned_role: bulkRole }),
    });
    setSelectedIds([]);
    await loadPending();
  };

  const handleExportPCI = () => {
    window.location.href = "/api/v1/compliance/pci-exception-log";
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 p-6 font-sans">
      <header className="flex flex-wrap items-center justify-between border-b border-slate-800 pb-4 mb-6">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">AEGIS</h1>
          <p className="text-sm text-slate-400">Multi-Site Retail Security Hub • Sydney Residency (australia-southeast1)</p>
        </div>
        <div className="flex gap-3">
          <button onClick={handleLogout} className="bg-slate-800 hover:bg-slate-700 px-4 py-2 rounded-lg text-sm">
            Sign out
          </button>
          <button onClick={handleExportPCI} className="bg-emerald-600 hover:bg-emerald-500 px-4 py-2 rounded-lg text-sm font-semibold">
            Export PCI DSS 11.3.1.2 Exception Log (CSV)
          </button>
        </div>
      </header>

      <nav className="flex gap-2 mb-6">
        {(["alerts", "triage", "topology"] as const).map((tab) => (
          <button
            key={tab}
            onClick={() => setActiveTab(tab)}
            className={`px-4 py-2 rounded-lg text-sm font-medium capitalize ${
              activeTab === tab ? "bg-indigo-600 text-white" : "bg-slate-900 text-slate-400 hover:text-white"
            }`}
          >
            {tab === "triage" ? `Pending Approval (${pendingAssets.length})` : tab === "alerts" ? "Fleet Alerts" : "Multi-Site Topology"}
          </button>
        ))}
      </nav>

      {activeTab === "topology" && (
        <div className="h-[500px] bg-slate-900 rounded-xl border border-slate-800 overflow-hidden">
          <ReactFlow nodes={topology.nodes} edges={topology.edges} fitView>
            <Background />
            <Controls />
          </ReactFlow>
        </div>
      )}

      {activeTab === "triage" && (
        <div className="bg-slate-900 rounded-xl border border-slate-800 p-5">
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-lg font-semibold">Gatekeeper Triage Queue (Default-Deny)</h2>
            <div className="flex items-center gap-3">
              <select
                value={bulkRole}
                onChange={(e) => setBulkRole(e.target.value)}
                className="bg-slate-800 border border-slate-700 rounded-md px-3 py-1.5 text-sm"
              >
                <option value="Store Router">Store Router</option>
                <option value="POS Back-of-House System">POS Back-of-House System</option>
                <option value="Head Office Server">Head Office Server</option>
                <option value="Retail Workstation">Retail Workstation</option>
              </select>
              <button
                disabled={selectedIds.length === 0}
                onClick={handleBulkApprove}
                className="bg-indigo-600 disabled:opacity-40 hover:bg-indigo-500 px-4 py-1.5 rounded-md text-sm font-semibold"
              >
                Day-1 Bulk-Approve ({selectedIds.length})
              </button>
            </div>
          </div>

          <table className="w-full text-left text-sm">
            <thead className="text-slate-400 border-b border-slate-800">
              <tr>
                <th className="py-2">Select</th>
                <th>Site</th>
                <th>IP Address</th>
                <th>MAC Address</th>
                <th>Hostname</th>
                <th>Vendor</th>
                <th>Likely device</th>
                <th>VLAN</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {pendingAssets.map((a) => (
                <tr key={a.id} className="border-b border-slate-800/60">
                  <td className="py-3">
                    <input
                      type="checkbox"
                      checked={selectedIds.includes(a.id)}
                      onChange={(e) =>
                        setSelectedIds((prev) => (e.target.checked ? [...prev, a.id] : prev.filter((id) => id !== a.id)))
                      }
                    />
                  </td>
                  <td>{a.siteId}</td>
                  <td className="font-mono">{a.ip}</td>
                  <td className="font-mono">{a.mac}</td>
                  <td>{a.hostname || <span className="text-slate-500">not announced</span>}</td>
                  <td>{a.vendor}</td>
                  <td>{a.deviceClass}</td>
                  <td>{a.vlan ?? <span className="text-slate-500">unknown</span>}</td>
                  <td><span className="bg-amber-500/20 text-amber-300 px-2 py-0.5 rounded text-xs">{a.status}</span></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {activeTab === "alerts" && (
        <div className="space-y-4">
          {alerts.length === 0 && (
            <p className="text-slate-400 text-sm">No open fleet alerts. Alerts appear after the nightly scan, or run one from the README.</p>
          )}
          {alerts.map((alert) => (
            <div key={alert.id} className="bg-slate-900 rounded-xl border border-slate-800 p-5">
              {alert.requiresUnverifiedWarning && alert.uiWarningBanner && (
                <div className="mb-3 bg-amber-950/80 border border-amber-500 text-amber-200 px-4 py-2 rounded-lg text-sm font-semibold">
                  {alert.uiWarningBanner}
                </div>
              )}
              <div className="flex items-center justify-between gap-4">
                <div>
                  <span className={`${SEVERITY_STYLE[alert.severity]} text-white text-xs font-bold px-2 py-0.5 rounded mr-2`}>{alert.severity}</span>
                  {alert.inCisaKev && <span className="bg-purple-600 text-white text-xs font-bold px-2 py-0.5 rounded mr-2">CISA KEV</span>}
                  {alert.status !== "NEW" && <span className="text-xs text-slate-400 mr-2">{alert.status}</span>}
                  <span className="font-semibold text-base">{alert.headline}</span>
                  <div className="text-xs text-slate-400 mt-1">{alert.title}</div>
                </div>
                <div className="text-right shrink-0">
                  <div className="text-xs text-slate-400">Composite Risk Score</div>
                  <div className={`text-xl font-bold ${SCORE_STYLE[alert.severity]}`}>{alert.compositeScore}/100</div>
                </div>
              </div>
              <div className="flex gap-2 mt-3 text-xs">
                <button onClick={() => toggleFindings(alert.id)} className="bg-slate-800 hover:bg-slate-700 px-3 py-1 rounded">
                  {openAlert === alert.id ? "Hide affected assets" : "Show affected assets"}
                </button>
                <button onClick={() => setAlertStatus(alert.id, "ACKNOWLEDGED")} className="bg-slate-800 hover:bg-slate-700 px-3 py-1 rounded">Acknowledge</button>
                <button onClick={() => setAlertStatus(alert.id, "SNOOZED")} className="bg-slate-800 hover:bg-slate-700 px-3 py-1 rounded">Snooze</button>
                <button onClick={() => setAlertStatus(alert.id, "RESOLVED")} className="bg-slate-800 hover:bg-slate-700 px-3 py-1 rounded">Mark resolved</button>
              </div>
              {openAlert === alert.id && remediations[alert.id] && (
                <div className="mt-3 text-sm space-y-2 bg-slate-950/60 rounded-lg p-3">
                  <p>{remediations[alert.id].executive_summary}</p>
                  <ol className="list-decimal ml-5 space-y-1">
                    {remediations[alert.id].remediation_steps.map((step, i) => <li key={i}>{step}</li>)}
                  </ol>
                  <p className="text-xs text-slate-400">Source: {remediations[alert.id].cited_advisory_reference}</p>
                  {remediations[alert.id].draft_script && (
                    <div>
                      <div className="text-xs font-semibold text-amber-300">{remediations[alert.id].draft_script!.review_banner}</div>
                      {/* Rendered as text, never as HTML: React escapes it */}
                      <pre className="bg-black/60 p-2 rounded text-xs overflow-x-auto whitespace-pre-wrap">{remediations[alert.id].draft_script!.content}</pre>
                    </div>
                  )}
                </div>
              )}
              {openAlert === alert.id && (
                <table className="w-full text-left text-xs mt-3">
                  <thead className="text-slate-400">
                    <tr><th className="py-1">Site</th><th>Host</th><th>Package</th><th>Installed</th><th>Fixed in</th><th>Advisory</th></tr>
                  </thead>
                  <tbody>
                    {alertFindings.map((f) => (
                      <tr key={`${f.asset_id}-${f.package}`} className="border-t border-slate-800/60">
                        <td className="py-1">{f.site_id}</td>
                        <td className="font-mono">{f.hostname || f.ip_address}</td>
                        <td className="font-mono">{f.package}</td>
                        <td className="font-mono">{f.installed_version}</td>
                        <td className="font-mono">{f.fixed_version ?? "no fix yet"}</td>
                        <td>{f.advisory_id}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
