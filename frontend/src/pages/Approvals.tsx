import { useState } from "react";
import { postJson } from "../api";
import type { Fleet } from "../fleet";
import { Button, EmptyState, PageHeader, td, th } from "../components/ui";

export const APPROVABLE_ROLES = ["Store Router", "POS Back-of-House System", "Head Office Server", "Retail Workstation"];

export default function Approvals({ fleet }: { fleet: Fleet }) {
  const { pending, loaded, refresh } = fleet;
  const [selected, setSelected] = useState<number[]>([]);
  const [role, setRole] = useState(APPROVABLE_ROLES[0]);

  const allSelected = pending.length > 0 && selected.length === pending.length;

  const approve = async () => {
    await postJson("/api/v1/gatekeeper/bulk-approve", { asset_ids: selected, assigned_role: role });
    setSelected([]);
    await refresh();
  };

  return (
    <>
      <PageHeader
        title="Approval queue"
        subtitle="Default-deny: new devices are observed passively and never actively scanned until an administrator approves them."
        actions={
          <>
            <label className="sr-only" htmlFor="bulk-role">Role to assign</label>
            <select id="bulk-role" value={role} onChange={(e) => setRole(e.target.value)}
              className="border border-line-strong bg-panel-2 px-2 py-1.5 text-xs text-ink">
              {APPROVABLE_ROLES.map((r) => <option key={r}>{r}</option>)}
            </select>
            <Button variant="primary" disabled={selected.length === 0} onClick={approve}>
              Approve {selected.length || ""} as {role}
            </Button>
          </>
        }
      />
      {loaded && pending.length === 0 ? (
        <EmptyState title="Nothing waiting for approval">New devices seen by a store agent appear here.</EmptyState>
      ) : (
        <div className="overflow-x-auto border border-line bg-panel">
          <table className="w-full text-sm">
            <thead className="border-b border-line">
              <tr>
                <th className={`${th} w-10`}>
                  <input type="checkbox" aria-label="Select all pending devices" checked={allSelected}
                    onChange={(e) => setSelected(e.target.checked ? pending.map((a) => a.id) : [])} />
                </th>
                <th className={th}>Site</th><th className={th}>IP address</th><th className={th}>MAC address</th>
                <th className={th}>Hostname</th><th className={th}>Vendor</th><th className={th}>Likely device</th><th className={th}>VLAN</th>
              </tr>
            </thead>
            <tbody>
              {pending.map((a) => (
                <tr key={a.id} className={`border-b border-line/70 last:border-0 ${selected.includes(a.id) ? "bg-accent/10" : ""}`}>
                  <td className={td}>
                    <input type="checkbox" aria-label={`Select ${a.hostname || a.ip_address}`} checked={selected.includes(a.id)}
                      onChange={(e) => setSelected((prev) => (e.target.checked ? [...prev, a.id] : prev.filter((id) => id !== a.id)))} />
                  </td>
                  <td className={`${td} font-mono text-xs`}>{a.site_id}</td>
                  <td className={`${td} font-mono text-xs`}>{a.ip_address}</td>
                  <td className={`${td} font-mono text-xs`}>{a.mac_address}</td>
                  <td className={td}>{a.hostname || <span className="text-ink-faint">not announced</span>}</td>
                  <td className={td}>{a.vendor ?? <span className="text-ink-faint">unknown</span>}</td>
                  <td className={td}>{a.device_class ?? <span className="text-ink-faint">unknown</span>}</td>
                  <td className={`${td} tabular-nums`}>{a.vlan_id ?? <span className="text-ink-faint">unknown</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}
