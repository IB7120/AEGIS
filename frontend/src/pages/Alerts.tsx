import { useEffect, useMemo, useState } from "react";
import { getJson, postJson, SEVERITIES, Unauthorized, type Alert, type AlertFinding, type AlertStatus, type Severity } from "../api";
import type { Fleet } from "../fleet";
import { groupAlerts, matchesSearch, scopeOf, type AlertGroup } from "../alertGroups";
import { hashQuery, replaceHashQuery } from "../router";
import { Button, EmptyState, PageHeader, SEV_BG, SEV_LABEL, SEV_TEXT, SeverityTag, Tag, td, th } from "../components/ui";

const STATUS_LABEL: Record<AlertStatus, string> = {
  NEW: "New",
  ACKNOWLEDGED: "Acknowledged",
  SNOOZED: "Snoozed",
  RESOLVED: "Resolved",
};

type StatusFilter = "open" | AlertStatus | "all";

interface Filters {
  q: string;
  tiers: Severity[];
  kev: boolean;
  noPatch: boolean;
  status: StatusFilter;
}

function readFilters(): Filters {
  const p = hashQuery();
  const tiers = (p.get("tier") ?? "").split(",").filter((t): t is Severity => (SEVERITIES as string[]).includes(t));
  const status = (p.get("status") ?? "open") as StatusFilter;
  return { q: p.get("q") ?? "", tiers, kev: p.get("kev") === "1", noPatch: p.get("nopatch") === "1", status };
}

function writeFilters(f: Filters) {
  const p = new URLSearchParams();
  if (f.q) p.set("q", f.q);
  if (f.tiers.length) p.set("tier", f.tiers.join(","));
  if (f.kev) p.set("kev", "1");
  if (f.noPatch) p.set("nopatch", "1");
  if (f.status !== "open") p.set("status", f.status);
  replaceHashQuery(p);
}

function memberVisible(a: Alert, status: StatusFilter): boolean {
  if (status === "all") return true;
  if (status === "open") return a.status !== "RESOLVED";
  return a.status === status;
}

function Toggle({ pressed, onClick, children, label }: { pressed: boolean; onClick: () => void; children: React.ReactNode; label?: string }) {
  return (
    <button type="button" aria-pressed={pressed} aria-label={label} onClick={onClick}
      className={`inline-flex items-center gap-1.5 border px-2.5 py-1.5 text-xs ${
        pressed ? "border-accent bg-accent/15 text-ink" : "border-line-strong bg-panel-2 text-ink-muted hover:text-ink"}`}>
      {children}
    </button>
  );
}

function GroupDetail({ group, onStatus }: { group: AlertGroup; onStatus: (id: number, s: AlertStatus) => void }) {
  const [findings, setFindings] = useState<AlertFinding[] | null>(null);
  const memberIds = group.members.map((m) => m.id).join(",");

  useEffect(() => {
    let live = true;
    setFindings(null);
    Promise.all(group.members.map((m) => getJson<AlertFinding[]>(`/api/v1/alerts/${m.id}/findings`).catch(() => [])))
      .then((lists) => live && setFindings(lists.flat().sort((a, b) => a.site_id.localeCompare(b.site_id))));
    return () => { live = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [memberIds]);

  const top = group.members[0];
  const r = group.members.find((m) => m.remediation)?.remediation;
  const banner = group.members.find((m) => m.requires_unverified_warning && m.ui_warning_banner)?.ui_warning_banner;

  return (
    <div className="space-y-5 border-t border-line bg-canvas/60 px-4 py-4 text-sm">
      {banner && <div role="note" className="border-l-2 border-sev-medium bg-sev-medium/10 px-3 py-2 font-medium text-ink">{banner}</div>}

      <dl className="grid grid-cols-2 gap-x-6 gap-y-2 text-xs sm:grid-cols-5">
        <div><dt className="text-ink-faint">Advisory</dt><dd className="font-mono text-ink">{group.cveId ?? "n/a"}</dd></div>
        <div><dt className="text-ink-faint">Packages</dt><dd className="font-mono text-ink">{group.packages.join(", ") || "n/a"}</dd></div>
        <div><dt className="text-ink-faint">EPSS</dt><dd className="tabular-nums text-ink">{(top.epss_score * 100).toFixed(1)}%</dd></div>
        <div><dt className="text-ink-faint">Vendor patch</dt><dd className="text-ink">{group.noPatch ? "Not yet released" : top.patch_available ? "Available" : "Unknown"}</dd></div>
        <div><dt className="text-ink-faint">Sites</dt><dd className="font-mono text-ink">{group.siteIds.join(", ")}</dd></div>
      </dl>

      <div>
        <h3 className="mb-1 text-[11px] font-semibold uppercase tracking-wider text-ink-muted">Alerts in this group</h3>
        <div className="overflow-x-auto border border-line">
          <table className="w-full whitespace-nowrap text-xs">
            <thead className="border-b border-line bg-panel">
              <tr><th className={th}>Scope</th><th className={th}>Tier</th><th className={`${th} text-right`}>Score</th><th className={th}>Status</th><th className={th}><span className="sr-only">Actions</span></th></tr>
            </thead>
            <tbody>
              {group.members.map((m) => (
                <tr key={m.id} className="border-b border-line/70 last:border-0">
                  <td className={`${td} text-ink`}>{scopeOf(m)}</td>
                  <td className={td}><SeverityTag severity={m.severity} /></td>
                  <td className={`${td} text-right font-semibold tabular-nums ${SEV_TEXT[m.severity]}`}>{Math.round(m.composite_risk_score)}</td>
                  <td className={td}>{STATUS_LABEL[m.status]}</td>
                  <td className={`${td} whitespace-nowrap text-right`}>
                    <div className="inline-flex gap-1.5">
                      <Button onClick={() => onStatus(m.id, "ACKNOWLEDGED")} disabled={m.status === "ACKNOWLEDGED"}>Acknowledge</Button>
                      <Button onClick={() => onStatus(m.id, "SNOOZED")} disabled={m.status === "SNOOZED"}>Snooze</Button>
                      {m.status === "RESOLVED"
                        ? <Button onClick={() => onStatus(m.id, "NEW")}>Reopen</Button>
                        : <Button onClick={() => onStatus(m.id, "RESOLVED")}>Resolve</Button>}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {r && (
        <div className="space-y-2">
          <h3 className="text-[11px] font-semibold uppercase tracking-wider text-ink-muted">Remediation advice</h3>
          <p className="text-ink">{r.executive_summary}</p>
          <ol className="ml-5 list-decimal space-y-1 text-ink">
            {r.remediation_steps.map((step, i) => <li key={i}>{step}</li>)}
          </ol>
          <p className="text-xs text-ink-faint">Source: {r.cited_advisory_reference}</p>
          {r.draft_script && (
            <div>
              <div className="text-xs font-semibold text-sev-medium">{r.draft_script.review_banner}</div>
              {/* Rendered as text, never as HTML: React escapes it */}
              <pre className="mt-1 overflow-x-auto whitespace-pre-wrap border border-line bg-black/50 p-3 font-mono text-xs">{r.draft_script.content}</pre>
            </div>
          )}
        </div>
      )}

      <div>
        <h3 className="mb-1 text-[11px] font-semibold uppercase tracking-wider text-ink-muted">Affected assets</h3>
        {findings === null ? (
          <p className="text-xs text-ink-faint">Loading…</p>
        ) : findings.length === 0 ? (
          <p className="text-xs text-ink-faint">No open findings recorded for this advisory.</p>
        ) : (
          <div className="overflow-x-auto border border-line">
            <table className="w-full whitespace-nowrap text-xs">
              <thead className="border-b border-line bg-panel">
                <tr><th className={th}>Site</th><th className={th}>Host</th><th className={th}>IP address</th><th className={th}>Package</th><th className={th}>Installed</th><th className={th}>Fixed in</th></tr>
              </thead>
              <tbody className="font-mono">
                {findings.map((f) => (
                  <tr key={`${f.asset_id}-${f.package}`} className="border-b border-line/70 last:border-0">
                    <td className={td}>{f.site_id}</td>
                    <td className={td}>{f.hostname || <span className="text-ink-faint">unnamed</span>}</td>
                    <td className={td}>{f.ip_address}</td>
                    <td className={td}>{f.package}</td>
                    <td className={td}>{f.installed_version}</td>
                    <td className={td}>{f.fixed_version ?? <span className="text-sev-medium">no fix yet</span>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

export default function Alerts({ fleet }: { fleet: Fleet }) {
  const { loaded, refresh } = fleet;
  const [filters, setFilters] = useState<Filters>(readFilters);
  const [openKey, setOpenKey] = useState<string | null>(null);
  const [withResolved, setWithResolved] = useState<Alert[] | null>(null);

  const needResolved = filters.status === "all" || filters.status === "RESOLVED";

  // The shared fleet data leaves resolved alerts out; fetch them only when asked for
  useEffect(() => {
    if (!needResolved) return setWithResolved(null);
    getJson<Alert[]>("/api/v1/alerts?include_resolved=true").then(setWithResolved).catch(() => setWithResolved([]));
  }, [needResolved, fleet.alerts]);

  const update = (patch: Partial<Filters>) => {
    const next = { ...filters, ...patch };
    setFilters(next);
    writeFilters(next);
  };

  const source = needResolved ? withResolved ?? [] : fleet.alerts;
  const groups = useMemo(() => groupAlerts(source.filter((a) => memberVisible(a, filters.status))), [source, filters.status]);
  const visible = groups.filter((g) =>
    (filters.tiers.length === 0 || filters.tiers.includes(g.severity)) &&
    (!filters.kev || g.inKev) &&
    (!filters.noPatch || g.noPatch) &&
    matchesSearch(g, filters.q));

  const tierCounts = Object.fromEntries(SEVERITIES.map((s) => [s, groups.filter((g) => g.severity === s).length])) as Record<Severity, number>;
  const filtered = filters.q !== "" || filters.tiers.length > 0 || filters.kev || filters.noPatch || filters.status !== "open";

  const setStatus = async (id: number, status: AlertStatus) => {
    try {
      await postJson(`/api/v1/alerts/${id}/status`, { status });
    } catch (e) {
      if (e instanceof Unauthorized) return refresh();
    }
    await refresh();
  };

  const alertCount = groups.reduce((n, g) => n + g.members.length, 0);

  return (
    <>
      <PageHeader title="Fleet alerts"
        subtitle={`${groups.length} advisories · ${alertCount} alerts. One row per advisory; the hub raises a separate alert for each asset role it affects.`} />

      <div className="mb-3 flex flex-wrap items-center gap-2 border border-line bg-panel p-2">
        <label className="sr-only" htmlFor="alert-search">Search alerts</label>
        <input id="alert-search" type="search" value={filters.q} onChange={(e) => update({ q: e.target.value })}
          placeholder="Search CVE, package, site…"
          className="min-w-60 flex-1 border border-line-strong bg-canvas px-3 py-1.5 text-sm text-ink placeholder:text-ink-faint focus:border-accent focus:outline-none" />
        <div className="flex flex-wrap gap-1" role="group" aria-label="Tier">
          {SEVERITIES.map((s) => (
            <Toggle key={s} pressed={filters.tiers.includes(s)}
              onClick={() => update({ tiers: filters.tiers.includes(s) ? filters.tiers.filter((t) => t !== s) : [...filters.tiers, s] })}>
              <span aria-hidden className={`h-2 w-2 ${SEV_BG[s]}`} />{SEV_LABEL[s]}
              <span className="tabular-nums text-ink-faint">{tierCounts[s]}</span>
            </Toggle>
          ))}
        </div>
        <Toggle pressed={filters.kev} onClick={() => update({ kev: !filters.kev })}>CISA KEV</Toggle>
        <Toggle pressed={filters.noPatch} onClick={() => update({ noPatch: !filters.noPatch })}>No vendor patch</Toggle>
        <label className="sr-only" htmlFor="alert-status">Status</label>
        <select id="alert-status" value={filters.status} onChange={(e) => update({ status: e.target.value as StatusFilter })}
          className="border border-line-strong bg-panel-2 px-2 py-1.5 text-xs text-ink">
          <option value="open">All open</option>
          <option value="NEW">New</option>
          <option value="ACKNOWLEDGED">Acknowledged</option>
          <option value="SNOOZED">Snoozed</option>
          <option value="RESOLVED">Resolved</option>
          <option value="all">Everything, incl. resolved</option>
        </select>
        {filtered && <Button variant="ghost" onClick={() => update({ q: "", tiers: [], kev: false, noPatch: false, status: "open" })}>Clear filters</Button>}
      </div>

      {loaded && groups.length === 0 && !filtered ? (
        <EmptyState title="No open fleet alerts">Alerts appear after the nightly scan, or run one from the README.</EmptyState>
      ) : visible.length === 0 ? (
        <EmptyState title="No alerts match these filters">{groups.length} advisories are hidden by the current filters.</EmptyState>
      ) : (
        <div className="border border-line bg-panel">
          <div className="hidden grid-cols-[110px_72px_1fr_70px_70px] border-b border-line md:grid">
            <div className={th}>Tier</div><div className={`${th} text-right`}>Score</div><div className={th}>Advisory</div>
            <div className={`${th} text-right`}>Sites</div><div className={`${th} text-right`}>Assets</div>
          </div>
          <ul>
            {visible.map((g) => {
              const open = openKey === g.key;
              return (
                <li key={g.key} className="border-b border-line last:border-0">
                  <button onClick={() => setOpenKey(open ? null : g.key)} aria-expanded={open}
                    className={`grid w-full grid-cols-[1fr_auto] items-start gap-x-3 px-1 py-1 text-left text-sm hover:bg-panel-2 md:grid-cols-[110px_72px_1fr_70px_70px] md:items-center md:gap-0 ${open ? "bg-panel-2" : ""}`}>
                    <div className={td}><SeverityTag severity={g.severity} /></div>
                    <div className={`${td} text-right text-base font-semibold tabular-nums ${SEV_TEXT[g.severity]}`}>
                      {g.score}<span className="text-xs font-normal text-ink-faint">/100</span>
                    </div>
                    <div className={`${td} col-span-2 md:col-span-1`}>
                      <div className="font-medium text-ink">{g.headline}</div>
                      <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-xs text-ink-faint">
                        <span className="font-mono">{g.cveId}</span>
                        <span aria-hidden>·</span>
                        <span>{g.members.map(scopeOf).join("; ")}</span>
                        {g.inKev && <Tag tone="kev" title="Listed in CISA's Known Exploited Vulnerabilities catalogue">CISA KEV</Tag>}
                        {g.noPatch && <Tag tone="warn">No vendor patch</Tag>}
                        {g.members.every((m) => m.status === "RESOLVED") && <Tag>Resolved</Tag>}
                      </div>
                    </div>
                    <div className={`${td} hidden text-right tabular-nums md:block`}>{g.siteIds.length}</div>
                    <div className={`${td} hidden text-right tabular-nums md:block`}>{g.assetCount}</div>
                  </button>
                  {open && <GroupDetail group={g} onStatus={setStatus} />}
                </li>
              );
            })}
          </ul>
        </div>
      )}
    </>
  );
}
