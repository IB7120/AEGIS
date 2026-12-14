import React, { useState } from "react";
import ReactFlow, { Background, Controls, Node, Edge } from "reactflow";
import "reactflow/dist/style.css";

interface PendingAsset {
  id: number;
  siteId: string;
  ip: string;
  mac: string;
  hostname: string;
  vlan: number;
  status: "PENDING_APPROVAL" | "APPROVED" | "PASSIVE_ONLY" | "BYOD_PASSIVE_ONLY";
}

interface FleetAlertItem {
  id: number;
  cveId: string;
  title: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  compositeScore: number;
  inCisaKev: boolean;
  affectedSites: number;
  status: "NEW" | "ACKNOWLEDGED" | "SNOOZED" | "RESOLVED";
  requiresUnverifiedWarning?: boolean;
  uiWarningBanner?: string;
}

const initialNodes: Node[] = [
  { id: "ho", position: { x: 250, y: 20 }, data: { label: "Head Office Hub (Sydney)" }, style: { background: "#1e293b", color: "#fff", borderRadius: 8 } },
  { id: "s1", position: { x: 60, y: 150 }, data: { label: "Store-001 (Parramatta) — 14 Assets" } },
  { id: "s2", position: { x: 260, y: 150 }, data: { label: "Store-042 (Melbourne) — 11 Assets" } },
  { id: "s3", position: { x: 460, y: 150 }, data: { label: "Store-118 (Brisbane) — 16 Assets" } },
];

const initialEdges: Edge[] = [
  { id: "e-ho-s1", source: "ho", target: "s1", animated: true, label: "mTLS/VPN" },
  { id: "e-ho-s2", source: "ho", target: "s2", animated: true, label: "mTLS/VPN" },
  { id: "e-ho-s3", source: "ho", target: "s3", animated: true, label: "mTLS/VPN" },
];

export default function App() {
  const [activeTab, setActiveTab] = useState<"topology" | "triage" | "alerts">("alerts");
  const [selectedIds, setSelectedIds] = useState<number[]>([]);
  const [bulkRole, setBulkRole] = useState<string>("Store Router");

  const [pendingAssets, setPendingAssets] = useState<PendingAsset[]>([
    { id: 101, siteId: "STORE-001", ip: "10.10.1.1", mac: "00:1A:2B:3C:4D:5E", hostname: "rtr-store001", vlan: 10, status: "PENDING_APPROVAL" },
    { id: 102, siteId: "STORE-042", ip: "10.10.42.10", mac: "00:1A:2B:3C:4D:99", hostname: "pos-boh-042", vlan: 20, status: "PENDING_APPROVAL" },
  ]);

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
    setPendingAssets((prev) => prev.filter((a) => !selectedIds.includes(a.id)));
    setSelectedIds([]);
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
