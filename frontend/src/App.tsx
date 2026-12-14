import { useCallback, useEffect, useState } from "react";
import ReactFlow, { Background, Controls, Node, Edge } from "reactflow";
import "reactflow/dist/style.css";
import type { FleetAlertItem, PendingAsset } from "./types";

const initialNodes: Node[] = [
  { id: "ho", position: { x: 250, y: 20 }, data: { label: "Head Office Hub (Sydney)" }, style: { background: "#1e293b", color: "#fff", borderRadius: 8 } },
  { id: "s1", position: { x: 60, y: 150 }, data: { label: "Store-001 (Parramatta) — 14 Assets" } },
  { id: "s2", position: { x: 260, y: 150 }, data: { label: "Store-042 (Melbourne) — 11 Assets" } },
  { id: "s3", position: { x: 460, y: 150 }, data: { label: "Store-118 (Brisbane) — 16 Assets" } },
];

const initialEdges: Edge[] = [
  { id: "e-ho-s1", source: "ho", target: "s1", animated: true, label: "TLS/VPN" },
  { id: "e-ho-s2", source: "ho", target: "s2", animated: true, label: "TLS/VPN" },
  { id: "e-ho-s3", source: "ho", target: "s3", animated: true, label: "TLS/VPN" },
];

interface ApiAsset {
  id: number;
  site_id: string;
  ip_address: string;
  mac_address: string;
  hostname: string | null;
  vlan_id: number | null;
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
        <h1 className="text-lg font-semibold">Digital Cybersecurity Consultant</h1>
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
        vlan: a.vlan_id ?? 0,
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

  const [alerts] = useState<FleetAlertItem[]>([
    {
      id: 1,
      cveId: "CVE-2026-1042",
      title: "CVE-2026-1042 affecting 118 Store Routers across 118 sites",
      severity: "CRITICAL",
      compositeScore: 94,
      inCisaKev: true,
      affectedSites: 118,
      status: "NEW",
    },
    {
      id: 2,
      cveId: "CVE-2026-9901",
      title: "CVE-2026-9901 (Zero-Day) affecting 4 Head Office Servers",
      severity: "CRITICAL",
      compositeScore: 88,
      inCisaKev: false,
      affectedSites: 1,
      status: "NEW",
      requiresUnverifiedWarning: true,
      uiWarningBanner: "Unverified AI Mitigation — Admin Review Required",
    },
  ]);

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
          <h1 className="text-2xl font-bold tracking-tight">Digital Cybersecurity Consultant</h1>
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
          <ReactFlow nodes={initialNodes} edges={initialEdges} fitView>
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
                  <td>{a.hostname}</td>
                  <td>{a.vlan}</td>
                  <td><span className="bg-amber-500/20 text-amber-300 px-2 py-0.5 rounded text-xs">{a.status}</span></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {activeTab === "alerts" && (
        <div className="space-y-4">
          {alerts.map((alert) => (
            <div key={alert.id} className="bg-slate-900 rounded-xl border border-slate-800 p-5">
              {alert.requiresUnverifiedWarning && (
                <div className="mb-3 bg-amber-950/80 border border-amber-500 text-amber-200 px-4 py-2 rounded-lg text-sm font-semibold">
                  ⚠️ {alert.uiWarningBanner}
                </div>
              )}
              <div className="flex items-center justify-between">
                <div>
                  <span className="bg-red-600 text-white text-xs font-bold px-2 py-0.5 rounded mr-2">{alert.severity}</span>
                  {alert.inCisaKev && <span className="bg-purple-600 text-white text-xs font-bold px-2 py-0.5 rounded mr-2">CISA KEV</span>}
                  <span className="font-semibold text-base">{alert.title}</span>
                </div>
                <div className="text-right">
                  <div className="text-xs text-slate-400">Composite Risk Score</div>
                  <div className="text-xl font-bold text-red-400">{alert.compositeScore}/100</div>
                </div>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
