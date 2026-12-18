import { useEffect, useState } from "react";
import { ago, getJson, isMerakiGear, Unauthorized, type Asset, type Finding, type QuarantineRequest, type VlanChange, type VlanProfiles } from "../api";
import { QuarantineButton } from "./Quarantine";
import { VlanButton } from "./Vlans";
import { groupAlerts } from "../alertGroups";
import type { Fleet } from "../fleet";
import { href, hrefQ } from "../router";
import { ApprovalTag, deviceLabel, EmptyState, PageHeader, Panel, SEV_TEXT, SeverityTag, Stat, Tag, td, th } from "../components/ui";
import { STALE_MS } from "./Sites";

export default function Site({ fleet, siteId }: { fleet: Fleet; siteId: string }) {
  const [assets, setAssets] = useState<Asset[] | null>(null);
  const [findings, setFindings] = useState<Finding[] | null>(null);
  const [quarantine, setQuarantine] = useState<QuarantineRequest[]>([]);
  const [vlanChanges, setVlanChanges] = useState<VlanChange[]>([]);
  const [profiles, setProfiles] = useState<VlanProfiles["profiles"]>([]);
  const [error, setError] = useState<string | null>(null);
  const [tick, setTick] = useState(0);
  const summary = fleet.sites.find((s) => s.site_id === siteId);

  useEffect(() => {
    let live = true;
    const q = encodeURIComponent(siteId);
    Promise.all([getJson<Asset[]>(`/api/v1/assets?site_id=${q}`), getJson<Finding[]>(`/api/v1/findings?site_id=${q}`),
      getJson<QuarantineRequest[]>("/api/v1/quarantine"), getJson<VlanChange[]>("/api/v1/vlan-changes"),
      getJson<VlanProfiles>(`/api/v1/vlan-profiles?site_id=${q}`)])
      .then(([a, f, qr, vc, vp]) => {
        if (live) {
          setAssets(a); setFindings(f); setError(null); setProfiles(vp.profiles);
          setVlanChanges(vc.filter((c) => c.site_id === siteId && ["PENDING", "APPLIED", "FAILED"].includes(c.status)));
          setQuarantine(qr.filter((r) => r.site_id === siteId && ["PENDING", "APPLIED", "FAILED"].includes(r.status)));
        }
      })
      .catch((e) => { if (e instanceof Unauthorized) fleet.refresh(); else if (live) setError(String(e.message ?? e)); });
    return () => { live = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [siteId, fleet.lastLoaded, tick]);

  const groups = groupAlerts(fleet.alerts.filter((a) => a.affected_site_ids.includes(siteId)));
  const pending = assets?.filter((a) => a.status === "PENDING_APPROVAL").length ?? summary?.pending ?? 0;
  const stale = !summary?.last_seen || Date.now() - new Date(summary.last_seen).getTime() > STALE_MS;

  if (fleet.loaded && !summary && assets?.length === 0) {
    return (
      <>
        <PageHeader title={siteId} subtitle={<a href={href("sites")} className="text-accent-strong hover:underline">All sites</a>} />
        <EmptyState title="No site with this ID">The hub has no assets recorded for {siteId}.</EmptyState>
      </>
    );
  }

  return (
    <>
      <PageHeader title={siteId}
        subtitle={<><a href={href("sites")} className="text-accent-strong underline underline-offset-2">Sites</a> / {siteId} · last agent report{" "}
          <span className={stale ? "text-sev-high" : ""}>{ago(summary?.last_seen)}</span></>} />
      {error && <p role="alert" className="mb-4 border-l-2 border-sev-critical bg-sev-critical/10 px-3 py-2 text-sm">Couldn't load this site: {error}</p>}

      <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
        <Stat label="Worst open tier" value={groups[0] ? <SeverityTag severity={groups[0].severity} /> : <span className="text-base text-ink-faint">None</span>} />
        <Stat label="Open advisories" value={groups.length} />
        <Stat label="Open findings" value={summary?.open_findings ?? findings?.length ?? 0} />
        <Stat label="Pending approval" value={pending} accent={pending ? SEV_TEXT.MEDIUM : undefined} note={`of ${summary?.assets ?? assets?.length ?? 0} assets`}
          to={pending ? href("approvals") : undefined} />
      </div>

      <Panel title="Open advisories at this site" className="mt-4" bodyClass="">
        {groups.length === 0 ? (
          <p className="px-4 py-3 text-sm text-ink-faint">No open alerts touch this site.</p>
        ) : (
          <table className="w-full text-sm">
            <thead className="border-b border-line"><tr><th className={th}>Tier</th><th className={`${th} text-right`}>Score</th><th className={th}>Advisory</th></tr></thead>
            <tbody>
              {groups.map((g) => (
                <tr key={g.key} className="border-b border-line/70 last:border-0">
                  <td className={td}><SeverityTag severity={g.severity} /></td>
                  <td className={`${td} text-right font-semibold tabular-nums ${SEV_TEXT[g.severity]}`}>{g.score}</td>
                  <td className={td}>
                    <a href={hrefQ(["alerts"], { q: g.cveId ?? g.headline })} className="text-ink hover:underline">{g.headline}</a>
                    <span className="ml-2 font-mono text-xs text-ink-faint">{g.cveId}</span>
                    {g.inKev && <span className="ml-2"><Tag tone="kev">KEV</Tag></span>}
                    {g.noPatch && <span className="ml-2"><Tag tone="warn">No patch</Tag></span>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Panel>

      <Panel title={`Assets${assets ? ` (${assets.length})` : ""}`} className="mt-4" bodyClass="overflow-x-auto">
        {assets === null ? <p className="px-4 py-3 text-sm text-ink-faint">Loading…</p> : assets.length === 0 ? (
          <p className="px-4 py-3 text-sm text-ink-faint">No assets recorded.</p>
        ) : (
          <table className="w-full text-sm">
            <thead className="border-b border-line">
              <tr><th className={th}>Status</th><th className={th}>Hostname</th><th className={th}>IP address</th><th className={th}>MAC address</th>
                <th className={th}>Role</th><th className={th}>VLAN</th><th className={th}>Device</th><th className={`${th} text-right`}>Findings</th><th className={th}>Last seen</th><th className={th}>Response</th></tr>
            </thead>
            <tbody>
              {assets.map((a) => (
                <tr key={a.id} className="border-b border-line/70 last:border-0">
                  <td className={td}><ApprovalTag status={a.status} /></td>
                  <td className={`${td} whitespace-nowrap`}>{a.hostname || <span className="text-ink-faint">not announced</span>}</td>
                  <td className={`${td} font-mono text-xs`}>{a.ip_address}</td>
                  <td className={`${td} font-mono text-xs`}>{a.mac_address}</td>
                  <td className={`${td} text-xs`}>{a.role}</td>
                  <td className={`${td} text-xs tabular-nums text-ink-muted`}>{a.vlan_id ?? "?"}</td>
                  {isMerakiGear(a) ? (
                    <td className={`${td} text-xs text-ink-muted`} title="Read from the Meraki Dashboard API">
                      {a.os_family}<div className="font-mono text-ink-faint">firmware {a.os_release}</div>
                    </td>
                  ) : (
                    <td className={`${td} max-w-56 truncate text-xs text-ink-muted`} title={deviceLabel(a.vendor, a.device_class).title}>{deviceLabel(a.vendor, a.device_class).text}</td>
                  )}
                  <td className={`${td} text-right tabular-nums ${a.open_findings ? "text-ink" : "text-ink-faint"}`}>{a.open_findings}</td>
                  <td className={`${td} text-xs text-ink-muted`} title={a.last_seen ?? undefined}>{ago(a.last_seen)}</td>
                  <td className={td}>
                    {!isMerakiGear(a) && (
                      <div className="flex flex-col items-start gap-1">
                        {a.status === "APPROVED" && (
                          <QuarantineButton asset={a} existing={quarantine.find((r) => r.asset_id === a.id)}
                            onDone={() => { setTick((t) => t + 1); fleet.refresh(); }} />
                        )}
                        <VlanButton asset={a} existing={vlanChanges.find((c) => c.asset_id === a.id)} profiles={profiles}
                          onDone={() => { setTick((t) => t + 1); fleet.refresh(); }} />
                      </div>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Panel>

      <Panel title={`Open findings${findings ? ` (${findings.length})` : ""}`} className="mt-4" bodyClass="overflow-x-auto">
        {findings === null ? <p className="px-4 py-3 text-sm text-ink-faint">Loading…</p> : findings.length === 0 ? (
          <p className="px-4 py-3 text-sm text-ink-faint">No open findings.</p>
        ) : (
          <table className="w-full whitespace-nowrap text-xs">
            <thead className="border-b border-line">
              <tr><th className={th}>Advisory</th><th className={th}>Host</th><th className={th}>Package</th><th className={th}>Installed</th>
                <th className={th}>Fixed in</th><th className={th}>Priority</th><th className={th}>First seen</th></tr>
            </thead>
            <tbody>
              {findings.map((f) => (
                <tr key={f.id} className="border-b border-line/70 last:border-0">
                  <td className={`${td} font-mono`}><a href={hrefQ(["alerts"], { q: f.cve_id, status: "all" })} className="hover:underline">{f.cve_id}</a></td>
                  <td className={`${td} font-mono`}>{f.hostname || f.ip_address}</td>
                  <td className={`${td} font-mono`}>{f.package}</td>
                  <td className={`${td} font-mono`}>{f.installed_version}</td>
                  <td className={`${td} font-mono`}>{f.fixed_version ?? <span className="text-sev-medium">no fix yet</span>}</td>
                  <td className={`${td} capitalize`}>{f.distro_priority ?? (f.cvss_score != null ? `CVSS ${f.cvss_score}` : "n/a")}</td>
                  <td className={`${td} text-ink-muted`}>{ago(f.first_seen)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Panel>
    </>
  );
}
