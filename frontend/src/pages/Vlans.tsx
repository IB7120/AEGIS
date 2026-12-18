import { useEffect, useState } from "react";
import { ago, getJson, postJson, Unauthorized, type VlanChange, type VlanChangeStatus, type VlanProfiles } from "../api";
import type { Fleet } from "../fleet";
import { href } from "../router";
import { Button, EmptyState, PageHeader, Panel, td, th } from "../components/ui";

const STATUS_STYLE: Record<VlanChangeStatus, string> = {
  PENDING: "border-sev-high/60 text-sev-high",
  APPLIED: "border-accent/60 text-accent-strong",
  FAILED: "border-sev-critical/60 text-sev-critical",
  REJECTED: "border-line-strong text-ink-faint",
  REVERTED: "border-line-strong text-ink-muted",
};

const STATUS_LABEL: Record<VlanChangeStatus, string> = {
  PENDING: "Waiting for approval",
  APPLIED: "Moved",
  FAILED: "Not moved",
  REJECTED: "Rejected",
  REVERTED: "Put back",
};

export function VlanStatusTag({ status }: { status: VlanChangeStatus }) {
  return <span className={`inline-block whitespace-nowrap border px-1.5 py-0.5 text-[11px] font-semibold ${STATUS_STYLE[status]}`}>{STATUS_LABEL[status]}</span>;
}

const vlanName = (vlan: number | null, label?: string | null) => (vlan == null ? "unknown" : label ? `${label} (${vlan})` : `VLAN ${vlan}`);

/** Approve, reject or revert one change. Approving takes a second click that says what happens. */
function Actions({ c, onDone }: { c: VlanChange; onDone: (msg: string) => void }) {
  const [confirming, setConfirming] = useState(false);
  const [busy, setBusy] = useState(false);
  const name = c.hostname || c.mac_address;
  const run = async (action: "approve" | "reject" | "revert") => {
    setBusy(true);
    try {
      const out = await postJson<VlanChange>(`/api/v1/vlan-changes/${c.id}/${action}`, {});
      onDone(`${name}: ${STATUS_LABEL[out.status].toLowerCase()}${out.result ? `. ${out.result}` : ""}`);
    } catch (e) {
      onDone(`Couldn't ${action} the change for ${name}: ${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setBusy(false);
      setConfirming(false);
    }
  };
  if (c.status === "PENDING") {
    return confirming ? (
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-xs text-sev-high">Move {name}'s switch port to {vlanName(c.to_vlan, c.to_label)}?</span>
        <Button variant="primary" disabled={busy} onClick={() => run("approve")}>Yes, move it</Button>
        <Button variant="ghost" disabled={busy} onClick={() => setConfirming(false)}>Cancel</Button>
      </div>
    ) : (
      <div className="flex gap-2">
        <Button variant="primary" disabled={busy} onClick={() => setConfirming(true)}>Approve</Button>
        <Button disabled={busy} onClick={() => run("reject")}>Reject</Button>
      </div>
    );
  }
  if (c.status === "APPLIED") {
    return <Button disabled={busy} onClick={() => run("revert")} title={`Put the port back on ${vlanName(c.from_vlan)}`}>Put back</Button>;
  }
  if (c.status === "FAILED") return <Button disabled={busy} onClick={() => run("revert")}>Close</Button>;
  return null;
}

export default function Vlans({ fleet }: { fleet: Fleet }) {
  const [rows, setRows] = useState<VlanChange[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [tick, setTick] = useState(0);
  const [profiles, setProfiles] = useState<VlanProfiles | null>(null);

  useEffect(() => {
    getJson<VlanProfiles>("/api/v1/vlan-profiles").then(setProfiles).catch(() => setProfiles(null));
  }, []);

  useEffect(() => {
    let live = true;
    getJson<VlanChange[]>("/api/v1/vlan-changes")
      .then((r) => { if (live) { setRows(r); setError(null); } })
      .catch((e) => { if (e instanceof Unauthorized) fleet.refresh(); else if (live) setError(String(e.message ?? e)); });
    return () => { live = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tick, fleet.lastLoaded]);

  const done = (msg: string) => { setNotice(msg); setTick((t) => t + 1); fleet.refresh(); };
  const open = rows?.filter((r) => r.status === "PENDING" || r.status === "APPLIED" || r.status === "FAILED") ?? [];
  const closed = rows?.filter((r) => !open.includes(r)) ?? [];

  const table = (list: VlanChange[], withActions: boolean) => (
    <table className="w-full text-sm">
      <thead className="border-b border-line">
        <tr><th className={th}>Status</th><th className={th}>Device</th><th className={th}>Site</th><th className={th}>Move</th>
          <th className={th}>Why</th><th className={th}>Requested</th><th className={th}>Switch port</th>{withActions && <th className={th}>Action</th>}</tr>
      </thead>
      <tbody>
        {list.map((c) => (
          <tr key={c.id} className="border-b border-line/70 last:border-0">
            <td className={td}><VlanStatusTag status={c.status} /></td>
            <td className={`${td} whitespace-nowrap`}>
              <div>{c.hostname || <span className="text-ink-faint">no hostname</span>}</div>
              <div className="font-mono text-xs text-ink-muted">{c.ip_address} · {c.mac_address}</div>
            </td>
            <td className={td}><a href={href("sites", c.site_id)} className="hover:underline">{c.site_id}</a></td>
            <td className={`${td} whitespace-nowrap text-xs`}>
              <span className="text-ink-muted">{vlanName(c.from_vlan)}</span> <span aria-hidden className="text-ink-faint">to</span> <span className="text-ink">{vlanName(c.to_vlan, c.to_label)}</span>
            </td>
            <td className={`${td} max-w-xs text-xs`}>{c.reason}</td>
            <td className={`${td} whitespace-nowrap text-xs text-ink-muted`} title={c.requested_at}>{c.requested_by}<div>{ago(c.requested_at)}</div></td>
            <td className={`${td} text-xs text-ink-muted`}>
              {c.port_id ? <>Port {c.port_id} on {c.switch_name || c.switch_serial}</> : c.decided_by ? null : "Found when approved"}
              {c.decided_by && <div>{c.decided_by}, {ago(c.decided_at)}</div>}
              {c.result && <div className="mt-1 max-w-xs text-ink-faint">{c.result}</div>}
            </td>
            {withActions && <td className={td}><Actions c={c} onDone={done} /></td>}
          </tr>
        ))}
      </tbody>
    </table>
  );

  return (
    <>
      <PageHeader title="VLAN changes" subtitle="Moving wired devices between VLANs through their Meraki switch port. Every move waits for an admin and can be put back." />
      <p className="mb-4 border-l-2 border-line-strong bg-panel-2 px-3 py-2 text-sm">
        {profiles?.configured
          ? <>Named VLANs: {profiles.profiles.map((p) => `${p.name} (${p.vlan})`).join(", ")}.</>
          : <>No named VLANs set for real stores yet. Add <span className="font-mono">VLAN_PROFILES</span> to .env, for example <span className="font-mono">{'{"POS": 20, "Cameras": 50, "Guest": 99}'}</span>. Demo stores use a built-in set.</>}
        {" "}AEGIS only touches a port that is an access port with nothing else plugged in behind it. Wi-Fi clients, trunk ports and Meraki gear are refused, and so is any VLAN outside the named list.
      </p>
      {error && <p role="alert" className="mb-4 border-l-2 border-sev-critical bg-sev-critical/10 px-3 py-2 text-sm">Couldn't load VLAN changes: {error}</p>}
      {notice && <p role="status" className="mb-4 border-l-2 border-accent bg-panel-2 px-3 py-2 text-sm">{notice}</p>}
      {rows === null ? <p className="text-sm text-ink-faint">Loading…</p> : rows.length === 0 ? (
        <EmptyState title="No VLAN changes">
          Ask for one with Change VLAN on a store page, or Move to camera VLAN on the Cameras page.
        </EmptyState>
      ) : (
        <>
          <Panel title={`Open (${open.length})`} bodyClass="overflow-x-auto">
            {open.length ? table(open, true) : <p className="px-4 py-3 text-sm text-ink-faint">Nothing waiting and nothing to put back.</p>}
          </Panel>
          {closed.length > 0 && <Panel title={`History (${closed.length})`} className="mt-4" bodyClass="overflow-x-auto">{table(closed, false)}</Panel>}
        </>
      )}
    </>
  );
}

/** Per-device control: pick a named VLAN and a reason, then file a PENDING change. */
export function VlanButton({ asset, existing, profiles, onDone, preset, label = "Change VLAN…" }: {
  asset: { id: number; hostname: string | null; mac_address: string; vlan_id: number | null };
  existing?: { status: VlanChangeStatus } | null;
  profiles: VlanProfiles["profiles"];
  onDone: () => void;
  preset?: { vlan: number; reason: string };
  label?: string;
}) {
  const [open, setOpen] = useState(false);
  const choices = profiles.filter((p) => p.vlan !== asset.vlan_id);
  const [target, setTarget] = useState<number | "">(preset?.vlan ?? "");
  const [reason, setReason] = useState(preset?.reason ?? "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  if (existing && ["PENDING", "APPLIED", "FAILED"].includes(existing.status)) {
    return <a href={href("vlans")} className="hover:underline"><VlanStatusTag status={existing.status} /></a>;
  }
  if (!choices.length) return null;
  if (!open) return <Button variant="ghost" onClick={() => setOpen(true)}>{label}</Button>;
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await postJson("/api/v1/vlan-changes", { asset_id: asset.id, to_vlan: target, reason });
      setOpen(false);
      onDone();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };
  const field = "border border-line-strong bg-canvas px-2 py-1 text-xs text-ink focus:border-accent focus:outline-none";
  return (
    <form onSubmit={submit} className="flex flex-wrap items-center gap-2">
      <select required value={target} onChange={(e) => setTarget(e.target.value ? Number(e.target.value) : "")}
        aria-label={`New VLAN for ${asset.hostname || asset.mac_address}`} className={field}>
        <option value="">Move to…</option>
        {choices.map((p) => <option key={p.vlan} value={p.vlan}>{p.name} ({p.vlan})</option>)}
      </select>
      <input required minLength={3} maxLength={500} value={reason} onChange={(e) => setReason(e.target.value)}
        placeholder="Reason" aria-label="Reason for the VLAN change" className={`${field} w-36`} />
      <Button type="submit" variant="primary" disabled={busy || target === ""}>Request</Button>
      <Button variant="ghost" onClick={() => setOpen(false)}>Cancel</Button>
      {error && <span role="alert" className="basis-full text-xs text-sev-critical">{error}</span>}
    </form>
  );
}
