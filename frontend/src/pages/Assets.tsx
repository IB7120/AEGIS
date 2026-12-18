import { useEffect, useState } from "react";
import { ago, postJson, Unauthorized, type ApprovalStatus, type Asset } from "../api";
import type { Fleet } from "../fleet";
import { hashQuery, href, replaceHashQuery } from "../router";
import { ApprovalTag, deviceLabel, Button, EmptyState, PageHeader, searchInput, td, th } from "../components/ui";

const PAGE = 50;
export const APPROVABLE_ROLES = ["Store Router", "POS Back-of-House System", "Head Office Server", "Retail Workstation"];
const ROLES = ["Head Office Server", "Store Router", "POS Back-of-House System", "Retail Workstation", "Network Printer", "BYOD Mobile/Laptop", "Security Camera", "Unclassified Device"];
const STATUSES: { value: ApprovalStatus; label: string }[] = [
  { value: "PENDING_APPROVAL", label: "Pending" },
  { value: "APPROVED", label: "Approved" },
  { value: "PASSIVE_ONLY", label: "Passive only" },
  { value: "BYOD_PASSIVE_ONLY", label: "BYOD, passive" },
  { value: "BLOCKED_EXCLUDED", label: "Excluded" },
];

interface Query { q: string; status: string; role: string; site: string; page: number }

function readQuery(defaultStatus: string): Query {
  const p = hashQuery();
  return { q: p.get("q") ?? "", status: p.get("status") ?? defaultStatus, role: p.get("role") ?? "", site: p.get("site") ?? "", page: Math.max(0, Number(p.get("page") ?? 0) || 0) };
}

const select = "border border-line-strong bg-panel-2 px-2 py-1.5 text-xs text-ink";

/**
 * The inventory and the approval queue are the same table: the queue is the
 * inventory with status=PENDING_APPROVAL preset, so it pages like the rest
 * (a 120-store rollout can put 400+ devices in the queue on day one).
 */
export default function Assets({ fleet, queue = false }: { fleet: Fleet; queue?: boolean }) {
  const defaultStatus = queue ? "PENDING_APPROVAL" : "";
  const [query, setQuery] = useState<Query>(() => readQuery(defaultStatus));
  const [typed, setTyped] = useState(query.q);
  const [rows, setRows] = useState<Asset[] | null>(null);
  const [total, setTotal] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<number[]>([]);
  const [role, setRole] = useState(APPROVABLE_ROLES[0]);
  const [confirming, setConfirming] = useState(false);

  const update = (patch: Partial<Query>) => {
    const next = { ...query, page: 0, ...patch };
    setQuery(next);
    const p = new URLSearchParams();
    Object.entries(next).forEach(([k, v]) => v && !(k === "status" && v === defaultStatus) && p.set(k, String(v)));
    replaceHashQuery(p);
  };

  // Search as you type, but only ask the hub once typing pauses for 300 ms
  useEffect(() => {
    if (typed === query.q) return;
    const t = window.setTimeout(() => update({ q: typed }), 300);
    return () => window.clearTimeout(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [typed]);

  useEffect(() => {
    let live = true;
    const p = new URLSearchParams({ limit: String(PAGE), offset: String(query.page * PAGE) });
    if (query.q) p.set("q", query.q);
    if (query.status) p.set("status", query.status);
    if (query.role) p.set("role", query.role);
    if (query.site) p.set("site_id", query.site);
    fetch(`/api/v1/assets?${p}`)
      .then(async (resp) => {
        if (resp.status === 401) throw new Unauthorized();
        if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
        const body: Asset[] = await resp.json();
        if (!live) return;
        setRows(body);
        setTotal(Number(resp.headers.get("X-Total-Count") ?? body.length));
        setError(null);
      })
      .catch((e) => { if (e instanceof Unauthorized) fleet.refresh(); else if (live) setError(String(e.message ?? e)); });
    return () => { live = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [query, fleet.lastLoaded]);

  const pendingOnPage = rows?.filter((a) => a.status === "PENDING_APPROVAL") ?? [];
  const pages = Math.max(1, Math.ceil(total / PAGE));
  const filtered = query.q || query.status !== defaultStatus || query.role || query.site;

  const approve = async () => {
    await postJson("/api/v1/gatekeeper/bulk-approve", { asset_ids: selected, assigned_role: role });
    setSelected([]);
    setConfirming(false);
    await fleet.refresh();
  };

  return (
    <>
      {queue ? (
        <PageHeader title="Approval queue"
          subtitle={`${total} devices waiting. Default-deny: a new device is observed passively & never actively scanned until an administrator approves it.`} />
      ) : (
        <PageHeader title="Asset inventory" subtitle={`${total} assets match · every device the store agents have seen, in any approval state.`} />
      )}

      <div className="mb-3 flex flex-wrap items-center gap-2 border border-line bg-panel p-2">
        <label className="sr-only" htmlFor="asset-search">Search assets</label>
        <input id="asset-search" type="search" className={`${searchInput} min-w-60 flex-1`} placeholder="Search hostname, IP, MAC or site…"
          value={typed} onChange={(e) => setTyped(e.target.value)} />
        <label className="sr-only" htmlFor="asset-status">Approval status</label>
        <select id="asset-status" className={select} value={query.status} onChange={(e) => update({ status: e.target.value })}>
          <option value="">Any status</option>
          {STATUSES.map((s) => <option key={s.value} value={s.value}>{s.label}</option>)}
        </select>
        <label className="sr-only" htmlFor="asset-role">Role</label>
        <select id="asset-role" className={select} value={query.role} onChange={(e) => update({ role: e.target.value })}>
          <option value="">Any role</option>
          {ROLES.map((r) => <option key={r}>{r}</option>)}
        </select>
        <label className="sr-only" htmlFor="asset-site">Site</label>
        <select id="asset-site" className={select} value={query.site} onChange={(e) => update({ site: e.target.value })}>
          <option value="">Any site</option>
          {fleet.sites.map((s) => <option key={s.site_id}>{s.site_id}</option>)}
        </select>
        {filtered && <Button variant="ghost" onClick={() => { setTyped(""); update({ q: "", status: defaultStatus, role: "", site: "" }); }}>Clear filters</Button>}
      </div>

      {selected.length > 0 && (
        <div className="mb-3 flex flex-wrap items-center gap-2 border border-accent/50 bg-accent/10 px-3 py-2 text-sm">
          <span>{selected.length} pending device{selected.length === 1 ? "" : "s"} selected.</span>
          <label className="sr-only" htmlFor="inv-role">Role to assign</label>
          <select id="inv-role" className={select} value={role} onChange={(e) => { setRole(e.target.value); setConfirming(false); }}>
            {APPROVABLE_ROLES.map((r) => <option key={r}>{r}</option>)}
          </select>
          {confirming ? (
            <>
              <span className="text-sev-medium">Approving allows active scans of these devices.</span>
              <Button variant="primary" onClick={approve}>Confirm approval</Button>
              <Button variant="ghost" onClick={() => setConfirming(false)}>Cancel</Button>
            </>
          ) : (
            <Button variant="primary" onClick={() => setConfirming(true)}>Approve as {role}</Button>
          )}
          <Button variant="ghost" onClick={() => { setSelected([]); setConfirming(false); }}>Clear selection</Button>
        </div>
      )}

      {error && <p role="alert" className="mb-3 border-l-2 border-sev-critical bg-sev-critical/10 px-3 py-2 text-sm">Couldn't load assets: {error}</p>}

      {rows === null ? (
        <p className="text-sm text-ink-faint">Loading…</p>
      ) : rows.length === 0 ? (
        <EmptyState title={filtered ? "No asset matches these filters" : queue ? "Nothing waiting for approval" : "No assets yet"}>
          {filtered ? "Clear a filter or search for less." : queue ? "New devices seen by a store agent appear here." : "Assets appear when a store agent sends its first report."}
        </EmptyState>
      ) : (
        <div className="overflow-x-auto border border-line bg-panel">
          <table className="w-full text-sm">
            <thead className="border-b border-line">
              <tr>
                <th className={`${th} w-10`}>
                  <input type="checkbox" aria-label="Select all pending devices on this page" disabled={pendingOnPage.length === 0}
                    checked={pendingOnPage.length > 0 && pendingOnPage.every((a) => selected.includes(a.id))}
                    onChange={(e) => setSelected((prev) => e.target.checked
                      ? [...new Set([...prev, ...pendingOnPage.map((a) => a.id)])]
                      : prev.filter((id) => !pendingOnPage.some((a) => a.id === id)))} />
                </th>
                <th className={th}>Status</th><th className={th}>Site</th><th className={th}>Hostname</th><th className={th}>IP address</th>
                <th className={`${th} hidden 2xl:table-cell`}>MAC address</th>{!queue && <th className={th}>Role</th>}<th className={th}>Device</th>
                <th className={`${th} text-right`}>Findings</th><th className={th}>Last seen</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((a) => {
                const pending = a.status === "PENDING_APPROVAL";
                return (
                  <tr key={a.id} className={`border-b border-line/70 last:border-0 ${selected.includes(a.id) ? "bg-accent/10" : ""}`}>
                    <td className={td}>
                      {pending && (
                        <input type="checkbox" aria-label={`Select ${a.hostname || a.ip_address}`} checked={selected.includes(a.id)}
                          onChange={(e) => setSelected((prev) => (e.target.checked ? [...prev, a.id] : prev.filter((id) => id !== a.id)))} />
                      )}
                    </td>
                    <td className={td}><ApprovalTag status={a.status} /></td>
                    <td className={`${td} whitespace-nowrap font-mono text-xs`}><a href={href("sites", a.site_id)} className="text-accent-strong hover:underline">{a.site_id}</a></td>
                    <td className={`${td} whitespace-nowrap`} title={`MAC ${a.mac_address}`}>{a.hostname || <span className="text-ink-faint">not announced</span>}</td>
                    <td className={`${td} whitespace-nowrap font-mono text-xs`}>{a.ip_address}</td>
                    <td className={`${td} hidden font-mono text-xs 2xl:table-cell`}>{a.mac_address}</td>
                    {!queue && <td className={`${td} whitespace-nowrap text-xs`}>{a.role}</td>}
                    <td className={`${td} max-w-56 truncate text-xs text-ink-muted`} title={deviceLabel(a.vendor, a.device_class).title}>{deviceLabel(a.vendor, a.device_class).text}</td>
                    <td className={`${td} text-right tabular-nums ${a.open_findings ? "text-ink" : "text-ink-faint"}`}>{a.open_findings}</td>
                    <td className={`${td} whitespace-nowrap text-xs text-ink-muted`} title={a.last_seen ?? undefined}>{ago(a.last_seen)}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          <div className="flex items-center justify-between gap-3 border-t border-line px-3 py-2 text-xs text-ink-muted">
            <span>Showing {query.page * PAGE + 1}–{query.page * PAGE + rows.length} of {total}</span>
            <div className="flex items-center gap-2">
              <Button disabled={query.page === 0} onClick={() => update({ page: query.page - 1 })}>Previous</Button>
              <span className="tabular-nums">Page {query.page + 1} of {pages}</span>
              <Button disabled={query.page + 1 >= pages} onClick={() => update({ page: query.page + 1 })}>Next</Button>
            </div>
          </div>
        </div>
      )}
    </>
  );
}
