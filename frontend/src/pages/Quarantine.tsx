import { useEffect, useState } from "react";
import { ago, getJson, postJson, Unauthorized, type Asset, type QuarantineRequest, type QuarantineSettings, type QuarantineStatus } from "../api";
import type { Fleet } from "../fleet";
import { href, hrefQ } from "../router";
import { Button, EmptyState, PageHeader, Panel, Tag, td, th } from "../components/ui";

const STATUS_STYLE: Record<QuarantineStatus, string> = {
  PENDING: "border-sev-high/60 text-sev-high",
  APPLIED: "border-sev-critical/60 text-sev-critical",
  FAILED: "border-sev-critical/60 text-sev-critical",
  REJECTED: "border-line-strong text-ink-faint",
  RELEASED: "border-line-strong text-ink-muted",
  DRY_RUN: "border-sev-medium/60 text-sev-medium",
};

const STATUS_LABEL: Record<QuarantineStatus, string> = {
  PENDING: "Waiting for approval",
  APPLIED: "Quarantined",
  FAILED: "Meraki call failed",
  REJECTED: "Rejected",
  RELEASED: "Released",
  DRY_RUN: "Would have blocked",
};

const MODE_TEXT: Record<QuarantineSettings["auto_mode"], string> = {
  live: "Automatic blocking is ON. AEGIS blocks unapproved devices on business VLANs and devices with actively exploited flaws without waiting. Payment gear, POS, servers and network gear are never blocked automatically; they wait here for approval and page someone.",
  dry_run: "Automatic blocking is in DRY RUN. AEGIS records what it would have blocked and sends nothing to Meraki. Set QUARANTINE_AUTO_MODE=live in .env to turn blocking on.",
  off: "Automatic blocking is OFF. Every block waits for an admin here.",
};

const BY_LABEL: Record<string, string> = { "aegis": "Proposed by AEGIS", "aegis-auto": "AEGIS (automatic)" };

function StatusTag({ status }: { status: QuarantineStatus }) {
  return <span className={`inline-block whitespace-nowrap border px-1.5 py-0.5 text-[11px] font-semibold ${STATUS_STYLE[status]}`}>{STATUS_LABEL[status]}</span>;
}

/** Approve, reject or release one request. Approving takes a second click that names what happens. */
function Actions({ r, onDone }: { r: QuarantineRequest; onDone: (msg: string) => void }) {
  const [confirming, setConfirming] = useState(false);
  const [busy, setBusy] = useState(false);
  const run = async (action: "approve" | "reject" | "release") => {
    setBusy(true);
    try {
      const out = await postJson<QuarantineRequest>(`/api/v1/quarantine/${r.id}/${action}`, {});
      onDone(`${r.hostname || r.mac_address}: ${STATUS_LABEL[out.status].toLowerCase()}${out.result ? `. ${out.result}` : ""}`);
    } catch (e) {
      onDone(`Couldn't ${action} request ${r.id}: ${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setBusy(false);
      setConfirming(false);
    }
  };
  if (r.status === "PENDING") {
    return confirming ? (
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-xs text-sev-high">Cut {r.hostname || r.mac_address} off the network?</span>
        <Button variant="primary" disabled={busy} onClick={() => run("approve")}>Yes, quarantine</Button>
        <Button variant="ghost" disabled={busy} onClick={() => setConfirming(false)}>Cancel</Button>
      </div>
    ) : (
      <div className="flex gap-2">
        <Button variant="primary" disabled={busy} onClick={() => setConfirming(true)}>Approve</Button>
        <Button disabled={busy} onClick={() => run("reject")}>Reject</Button>
      </div>
    );
  }
  if (r.status === "APPLIED" || r.status === "FAILED") {
    return <Button disabled={busy} onClick={() => run("release")}>Release</Button>;
  }
  return null;
}

export default function Quarantine({ fleet }: { fleet: Fleet }) {
  const [rows, setRows] = useState<QuarantineRequest[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [tick, setTick] = useState(0);
  const [mode, setMode] = useState<QuarantineSettings | null>(null);

  useEffect(() => {
    getJson<QuarantineSettings>("/api/v1/meraki/status").then(setMode).catch(() => setMode(null));
  }, []);

  useEffect(() => {
    let live = true;
    getJson<QuarantineRequest[]>("/api/v1/quarantine")
      .then((r) => { if (live) { setRows(r); setError(null); } })
      .catch((e) => { if (e instanceof Unauthorized) fleet.refresh(); else if (live) setError(String(e.message ?? e)); });
    return () => { live = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tick, fleet.lastLoaded]);

  const done = (msg: string) => { setNotice(msg); setTick((t) => t + 1); fleet.refresh(); };
  const open = rows?.filter((r) => r.status === "PENDING" || r.status === "APPLIED" || r.status === "FAILED") ?? [];
  const closed = rows?.filter((r) => !open.includes(r)) ?? [];

  const table = (list: QuarantineRequest[], withActions: boolean) => (
    <table className="w-full text-sm">
      <thead className="border-b border-line">
        <tr><th className={th}>Status</th><th className={th}>Device</th><th className={th}>Site</th><th className={th}>Why</th>
          <th className={th}>Requested</th><th className={th}>Decision</th>{withActions && <th className={th}>Action</th>}</tr>
      </thead>
      <tbody>
        {list.map((r) => (
          <tr key={r.id} className="border-b border-line/70 last:border-0">
            <td className={td}><StatusTag status={r.status} /></td>
            <td className={`${td} whitespace-nowrap`}>
              <div>{r.hostname || <span className="text-ink-faint">no hostname</span>}</div>
              <div className="font-mono text-xs text-ink-muted">{r.ip_address} · {r.mac_address}</div>
            </td>
            <td className={td}><a href={href("sites", r.site_id)} className="hover:underline">{r.site_id}</a></td>
            <td className={`${td} max-w-md text-xs`}>
              {r.reason}
              {r.cve_ids.map((c) => (
                <a key={c} href={hrefQ(["alerts"], { q: c })} className="ml-2 font-mono text-ink-muted hover:underline">{c}</a>
              ))}
            </td>
            <td className={`${td} whitespace-nowrap text-xs text-ink-muted`} title={r.requested_at}>
              {BY_LABEL[r.requested_by] ? <Tag>{BY_LABEL[r.requested_by]}</Tag> : r.requested_by}
              {r.trigger && r.trigger !== "manual" && <span className="ml-1 uppercase">{r.trigger === "kev" ? "KEV" : "Unapproved device"}</span>}
              <div>{ago(r.requested_at)}</div>
            </td>
            <td className={`${td} text-xs text-ink-muted`}>
              {r.decided_by ? <>{r.decided_by}, {ago(r.decided_at)}{r.policy && <div>Policy: {r.policy}</div>}</> : "Nothing sent to Meraki yet"}
              {r.result && <div className="mt-1 max-w-xs text-ink-faint">{r.result}</div>}
            </td>
            {withActions && <td className={td}><Actions r={r} onDone={done} /></td>}
          </tr>
        ))}
      </tbody>
    </table>
  );

  return (
    <>
      <PageHeader title="Quarantine"
        subtitle="Devices cut off through Meraki, and the requests waiting for an admin." />
      {mode && (
        <p className={`mb-4 border-l-2 px-3 py-2 text-sm ${mode.auto_mode === "live" ? "border-sev-high bg-sev-high/10" : "border-line-strong bg-panel-2"}`}>
          {MODE_TEXT[mode.auto_mode]} Limits: {mode.store_daily_max} automatic blocks per store and {mode.fleet_daily_max} across the fleet per 24 hours; past that, requests wait for approval.
          {mode.rogue_vlans.length ? ` Business VLANs watched: ${mode.rogue_vlans.join(", ")}.` : " No business VLANs set (QUARANTINE_ROGUE_VLANS), so unapproved devices aren't blocked yet."}
        </p>
      )}
      {error && <p role="alert" className="mb-4 border-l-2 border-sev-critical bg-sev-critical/10 px-3 py-2 text-sm">Couldn't load requests: {error}</p>}
      {notice && <p role="status" className="mb-4 border-l-2 border-accent bg-panel-2 px-3 py-2 text-sm">{notice}</p>}
      {rows === null ? <p className="text-sm text-ink-faint">Loading…</p> : rows.length === 0 ? (
        <EmptyState title="No quarantine requests">
          Request one from a device on its store page. The nightly cycle also proposes one for any device with an open finding on CISA's Known Exploited list.
        </EmptyState>
      ) : (
        <>
          <Panel title={`Open (${open.length})`} bodyClass="overflow-x-auto">
            {open.length ? table(open, true) : <p className="px-4 py-3 text-sm text-ink-faint">Nothing waiting and nothing quarantined.</p>}
          </Panel>
          {closed.length > 0 && (
            <Panel title={`History (${closed.length})`} className="mt-4" bodyClass="overflow-x-auto">{table(closed, false)}</Panel>
          )}
        </>
      )}
    </>
  );
}

/** Per-device button on the store page: asks for a reason, then files a PENDING request. */
export function QuarantineButton({ asset, existing, onDone }: {
  asset: Asset; existing?: QuarantineRequest; onDone: () => void;
}) {
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  if (existing) {
    return <a href={href("quarantine")} className="hover:underline"><StatusTag status={existing.status} /></a>;
  }
  if (!open) return <Button variant="ghost" onClick={() => setOpen(true)}>Quarantine…</Button>;
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      await postJson("/api/v1/quarantine", { asset_id: asset.id, reason });
      setOpen(false);
      onDone();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };
  return (
    <form onSubmit={submit} className="flex flex-wrap items-center gap-2">
      <input autoFocus required minLength={3} maxLength={500} value={reason} onChange={(e) => setReason(e.target.value)}
        placeholder="Reason" aria-label={`Reason to quarantine ${asset.hostname || asset.mac_address}`}
        className="w-40 border border-line-strong bg-canvas px-2 py-1 text-xs text-ink focus:border-accent focus:outline-none" />
      <Button type="submit" variant="primary" disabled={busy}>Request</Button>
      <Button variant="ghost" onClick={() => setOpen(false)}>Cancel</Button>
      {error && <span role="alert" className="text-xs text-sev-critical">{error}</span>}
    </form>
  );
}
