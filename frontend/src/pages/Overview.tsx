import { SEVERITIES, type Severity } from "../api";
import type { Fleet } from "../fleet";
import { href, hrefQ } from "../router";
import { groupAlerts } from "../alertGroups";
import { STALE_MS } from "./Sites";
import { EmptyState, PageHeader, Panel, SEV_BG, SEV_LABEL, SEV_TEXT, SeverityTag, Stat, Tag, td, th } from "../components/ui";

/** One stacked bar of open alerts by tier, with a legend that carries the counts. */
function TierBar({ counts, total }: { counts: Record<Severity, number>; total: number }) {
  if (total === 0) return <div className="h-3 bg-panel-2" />;
  return (
    <div>
      <div className="flex h-3 gap-[2px]" role="img"
        aria-label={SEVERITIES.map((s) => `${counts[s]} ${SEV_LABEL[s]}`).join(", ")}>
        {SEVERITIES.filter((s) => counts[s] > 0).map((s) => (
          <div key={s} className={SEV_BG[s]} style={{ flexGrow: counts[s] }} title={`${SEV_LABEL[s]}: ${counts[s]}`} />
        ))}
      </div>
      <ul className="mt-3 grid grid-cols-2 gap-x-6 gap-y-1.5 text-sm sm:grid-cols-4">
        {SEVERITIES.map((s) => (
          <li key={s} className="flex items-center justify-between gap-2">
            <SeverityTag severity={s} />
            <span className="tabular-nums text-ink">{counts[s]}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

export default function Overview({ fleet }: { fleet: Fleet }) {
  const { alerts, pending, sites, loaded } = fleet;
  const counts = Object.fromEntries(SEVERITIES.map((s) => [s, alerts.filter((a) => a.severity === s).length])) as Record<Severity, number>;
  const kev = alerts.filter((a) => a.in_cisa_kev).length;
  const noPatch = alerts.filter((a) => a.patch_available === false).length;
  const totalAssets = sites.reduce((n, s) => n + s.assets, 0);
  const sitesWithFindings = sites.filter((s) => s.open_findings > 0).length;
  const silent = sites.filter((s) => !s.last_seen || Date.now() - new Date(s.last_seen).getTime() > STALE_MS).length;
  const worstSites = [...sites].sort((a, b) => b.open_findings - a.open_findings || b.pending - a.pending).slice(0, 8);
  const maxFindings = Math.max(1, ...worstSites.map((s) => s.open_findings));
  const groups = groupAlerts(alerts);
  const topGroups = groups.slice(0, 6);

  return (
    <>
      <PageHeader title="Fleet overview" subtitle={`${sites.length} sites reporting · ${totalAssets} known assets`} />

      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
        <Stat label="Open alerts" value={alerts.length} note={`${groups.length} advisories`} to={href("alerts")} />
        <Stat label="Critical" value={counts.CRITICAL} accent={counts.CRITICAL ? SEV_TEXT.CRITICAL : undefined} note="Instant-notify tier"
          to={hrefQ(["alerts"], { tier: "CRITICAL" })} />
        <Stat label="CISA KEV" value={kev} accent={kev ? SEV_TEXT.CRITICAL : undefined} note="Exploited in the wild" to={hrefQ(["alerts"], { kev: "1" })} />
        <Stat label="No vendor patch" value={noPatch} accent={noPatch ? SEV_TEXT.MEDIUM : undefined} note="Containment only"
          to={hrefQ(["alerts"], { nopatch: "1" })} />
        <Stat label="Pending approval" value={pending.length} accent={pending.length ? SEV_TEXT.MEDIUM : undefined} note="Default-deny queue"
          to={href("approvals")} />
        <Stat label="Sites with findings" value={`${sitesWithFindings}/${sites.length}`} note={silent ? <span className="text-sev-high">{silent} silent for 24 h+</span> : "All agents reporting"} to={href("sites")} />
      </div>

      <Panel title="Open alerts by tier" className="mt-4">
        <TierBar counts={counts} total={alerts.length} />
      </Panel>

      <div className="mt-4 grid gap-4 xl:grid-cols-5">
        <Panel title="Highest-risk advisories" className="xl:col-span-3" bodyClass=""
          actions={<a href={href("alerts")} className="text-xs text-accent-strong hover:underline">All alerts</a>}>
          {loaded && topGroups.length === 0 ? (
            <div className="p-4"><EmptyState title="No open alerts">Alerts appear after the nightly scan.</EmptyState></div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead className="border-b border-line">
                  <tr><th className={th}>Tier</th><th className={`${th} text-right`}>Score</th><th className={th}>Alert</th><th className={`${th} text-right`}>Sites</th></tr>
                </thead>
                <tbody>
                  {topGroups.map((g) => (
                    <tr key={g.key} className="border-b border-line/70 last:border-0">
                      <td className={td}><SeverityTag severity={g.severity} /></td>
                      <td className={`${td} text-right font-semibold tabular-nums ${SEV_TEXT[g.severity]}`}>{g.score}</td>
                      <td className={td}>
                        <a href={hrefQ(["alerts"], { q: g.cveId ?? g.headline })} className="text-ink hover:underline">{g.headline}</a>
                        <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-xs text-ink-faint">
                          <span className="font-mono">{g.cveId}</span>
                          {g.inKev && <Tag tone="kev">KEV</Tag>}
                          {g.noPatch && <Tag tone="warn">No patch</Tag>}
                        </div>
                      </td>
                      <td className={`${td} text-right tabular-nums`}>{g.siteIds.length}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Panel>

        <Panel title="Sites by open findings" className="xl:col-span-2" bodyClass=""
          actions={<a href={href("sites")} className="text-xs text-accent-strong hover:underline">All sites</a>}>
          {loaded && worstSites.length === 0 ? (
            <div className="p-4"><EmptyState title="No sites reporting yet">Sites appear when their agent sends its first report.</EmptyState></div>
          ) : (
            <table className="w-full text-sm">
              <thead className="border-b border-line">
                <tr><th className={th}>Site</th><th className={th}>Open findings</th><th className={`${th} text-right`}>Pending</th><th className={`${th} text-right`}>Assets</th></tr>
              </thead>
              <tbody>
                {worstSites.map((s) => (
                  <tr key={s.site_id} className="border-b border-line/70 last:border-0">
                    <td className={`${td} whitespace-nowrap font-mono text-xs`}><a href={href("sites", s.site_id)} className="text-accent-strong hover:underline">{s.site_id}</a></td>
                    <td className={td}>
                      <div className="flex items-center gap-2">
                        <div className="h-2 w-24 bg-panel-2" aria-hidden>
                          <div className="h-2 bg-ink-muted" style={{ width: `${(s.open_findings / maxFindings) * 100}%` }} />
                        </div>
                        <span className="tabular-nums">{s.open_findings}</span>
                      </div>
                    </td>
                    <td className={`${td} text-right tabular-nums ${s.pending ? "text-sev-medium" : "text-ink-faint"}`}>{s.pending}</td>
                    <td className={`${td} text-right tabular-nums text-ink-muted`}>{s.assets}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Panel>
      </div>
    </>
  );
}
