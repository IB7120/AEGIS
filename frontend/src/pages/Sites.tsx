import { useState } from "react";
import { ago, SEVERITIES, worstTierBySite, type Severity } from "../api";
import type { Fleet } from "../fleet";
import { href } from "../router";
import { EmptyState, PageHeader, searchInput, SeverityTag, SortHeader, td } from "../components/ui";

type Key = "site" | "tier" | "findings" | "pending" | "assets" | "seen";

/** Agents report at least every few minutes; a day of silence means one is down. */
export const STALE_MS = 24 * 3600 * 1000;

export default function Sites({ fleet }: { fleet: Fleet }) {
  const { sites, alerts, loaded } = fleet;
  const [q, setQ] = useState("");
  const [onlyStale, setOnlyStale] = useState(false);
  const isStale = (iso: string | null) => !iso || Date.now() - new Date(iso).getTime() > STALE_MS;
  const [sort, setSort] = useState<{ key: Key; dir: 1 | -1 }>({ key: "tier", dir: 1 });
  const worst = worstTierBySite(alerts);
  const tierRank = (s: string) => { const t = worst.get(s); return t ? SEVERITIES.indexOf(t) : 99; };

  const rows = sites
    .filter((s) => s.site_id.toLowerCase().includes(q.trim().toLowerCase()) && (!onlyStale || isStale(s.last_seen)))
    .sort((a, b) => {
      const v: Record<Key, number> = {
        site: a.site_id.localeCompare(b.site_id),
        tier: tierRank(a.site_id) - tierRank(b.site_id) || b.open_findings - a.open_findings,
        findings: b.open_findings - a.open_findings,
        pending: b.pending - a.pending,
        assets: b.assets - a.assets,
        seen: (a.last_seen ?? "").localeCompare(b.last_seen ?? ""),
      };
      return v[sort.key] * sort.dir || a.site_id.localeCompare(b.site_id);
    });

  const onSort = (k: Key) => setSort((s) => (s.key === k ? { key: k, dir: (s.dir * -1) as 1 | -1 } : { key: k, dir: 1 }));
  const stale = sites.filter((s) => isStale(s.last_seen)).length;

  return (
    <>
      <PageHeader title="Sites" subtitle={`${sites.length} sites · ${stale} not heard from in 24 h`} />
      <div className="mb-3 flex items-center gap-2 border border-line bg-panel p-2">
        <label className="sr-only" htmlFor="site-search">Search sites</label>
        <input id="site-search" type="search" className={`${searchInput} w-72`} placeholder="Search site ID…" value={q} onChange={(e) => setQ(e.target.value)} />
        <button type="button" aria-pressed={onlyStale} onClick={() => setOnlyStale(!onlyStale)}
          className={`border px-2.5 py-1.5 text-xs ${onlyStale ? "border-accent bg-accent/15 text-ink" : "border-line-strong bg-panel-2 text-ink-muted hover:text-ink"}`}>
          Silent for 24 h+ <span className="tabular-nums text-ink-faint">{stale}</span>
        </button>
        <span className="ml-auto pr-2 text-xs text-ink-faint">{rows.length} shown</span>
      </div>
      {loaded && sites.length === 0 ? (
        <EmptyState title="No sites reporting yet">Sites appear when their agent sends its first report.</EmptyState>
      ) : rows.length === 0 ? (
        <EmptyState title="No site matches that search" />
      ) : (
        <div className="overflow-x-auto border border-line bg-panel">
          <table className="w-full text-sm">
            <thead className="border-b border-line">
              <tr>
                <SortHeader label="Site" k="site" sort={sort} onSort={onSort} />
                <SortHeader label="Worst open tier" k="tier" sort={sort} onSort={onSort} />
                <SortHeader label="Open findings" k="findings" sort={sort} onSort={onSort} align="right" />
                <SortHeader label="Pending" k="pending" sort={sort} onSort={onSort} align="right" />
                <SortHeader label="Assets" k="assets" sort={sort} onSort={onSort} align="right" />
                <SortHeader label="Last report" k="seen" sort={sort} onSort={onSort} />
              </tr>
            </thead>
            <tbody>
              {rows.map((s) => {
                const tier = worst.get(s.site_id) as Severity | undefined;
                const silent = isStale(s.last_seen);
                return (
                  <tr key={s.site_id} className="border-b border-line/70 last:border-0 hover:bg-panel-2">
                    <td className={td}><a href={href("sites", s.site_id)} className="font-mono text-xs text-accent-strong hover:underline">{s.site_id}</a></td>
                    <td className={td}>{tier ? <SeverityTag severity={tier} /> : <span className="text-xs text-ink-faint">None</span>}</td>
                    <td className={`${td} text-right tabular-nums`}>{s.open_findings}</td>
                    <td className={`${td} text-right tabular-nums ${s.pending ? "text-sev-medium" : "text-ink-faint"}`}>{s.pending}</td>
                    <td className={`${td} text-right tabular-nums text-ink-muted`}>{s.assets}</td>
                    <td className={`${td} text-xs ${silent ? "text-sev-high" : "text-ink-muted"}`} title={s.last_seen ?? undefined}>{ago(s.last_seen)}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}
