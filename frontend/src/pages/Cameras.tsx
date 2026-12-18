import { useEffect, useMemo, useState } from "react";
import { ago, getJson, Unauthorized, type Camera, type CamerasResponse, type VlanProfiles } from "../api";
import type { Fleet } from "../fleet";
import { hashQuery, href, hrefQ, replaceHashQuery } from "../router";
import { ApprovalTag, EmptyState, PageHeader, Panel, SEV_TEXT, Stat, Tag, searchInput, td, th } from "../components/ui";
import { VlanButton } from "./Vlans";

const HEALTH_STYLE: Record<Camera["health"], string> = {
  online: "border-line-strong text-ink",
  offline: "border-sev-high/60 text-sev-high",
  alerting: "border-sev-medium/60 text-sev-medium",
  dormant: "border-line-strong text-ink-faint",
};
const HEALTH_LABEL: Record<Camera["health"], string> = { online: "Online", offline: "Offline", alerting: "Fault", dormant: "Dormant" };

type Filter = "" | "problems" | "offline" | "wrong_vlan" | "kev";

function HealthTag({ c, offlineMinutes }: { c: Camera; offlineMinutes: number }) {
  const why = c.health_source === "meraki"
    ? "Reported by the Meraki Dashboard API"
    : `No Meraki data: online means a store agent saw it in the last ${offlineMinutes} minutes`;
  return <span title={why} className={`inline-block whitespace-nowrap border px-1.5 py-0.5 text-[11px] font-semibold ${HEALTH_STYLE[c.health]}`}>{HEALTH_LABEL[c.health]}</span>;
}

export default function Cameras({ fleet }: { fleet: Fleet }) {
  const [data, setData] = useState<CamerasResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [tick, setTick] = useState(0);
  const [profiles, setProfiles] = useState<{ real: VlanProfiles["profiles"]; demo: VlanProfiles["profiles"] }>({ real: [], demo: [] });
  const [site, setSite] = useState(() => hashQuery().get("site") ?? "");
  const [filter, setFilter] = useState<Filter>(() => (hashQuery().get("show") as Filter) ?? "");
  const [q, setQ] = useState("");

  useEffect(() => {
    // Profiles are the same for every real store; DEMO- stores get the built-in set
    Promise.all([getJson<VlanProfiles>("/api/v1/vlan-profiles"), getJson<VlanProfiles>("/api/v1/vlan-profiles?site_id=DEMO-")])
      .then(([real, demo]) => setProfiles({ real: real.profiles, demo: demo.profiles }))
      .catch(() => undefined);
  }, []);

  useEffect(() => {
    let live = true;
    getJson<CamerasResponse>("/api/v1/cameras")
      .then((r) => { if (live) { setData(r); setError(null); } })
      .catch((e) => { if (e instanceof Unauthorized) fleet.refresh(); else if (live) setError(String(e.message ?? e)); });
    return () => { live = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tick, fleet.lastLoaded]);

  useEffect(() => {
    const p = new URLSearchParams();
    if (site) p.set("site", site);
    if (filter) p.set("show", filter);
    replaceHashQuery(p);
  }, [site, filter]);

  const sites = useMemo(() => [...new Set((data?.cameras ?? []).map((c) => c.site_id))].sort(), [data]);
  const shown = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return (data?.cameras ?? []).filter((c) => {
      if (site && c.site_id !== site) return false;
      const down = c.health === "offline" || c.health === "alerting";
      if (filter === "offline" && !down) return false;
      if (filter === "wrong_vlan" && !c.wrong_vlan) return false;
      if (filter === "kev" && !c.kev_findings) return false;
      if (filter === "problems" && !(down || c.wrong_vlan || c.open_findings || c.approval === "PENDING_APPROVAL")) return false;
      return !needle || [c.hostname, c.ip_address, c.mac_address, c.make, c.site_id].some((v) => (v ?? "").toLowerCase().includes(needle));
    });
  }, [data, site, filter, q]);

  const s = data?.summary;
  const toggle = (f: Filter) => setFilter(filter === f ? "" : f);
  const tile = (f: Filter, body: React.ReactNode) => (
    <button type="button" onClick={() => toggle(f)} aria-pressed={filter === f}
      className={`h-full text-left [&>*]:h-full ${filter === f ? "outline outline-2 outline-accent" : ""}`}>{body}</button>
  );

  return (
    <>
      <PageHeader title="Cameras"
        subtitle={s ? `${s.total} camera${s.total === 1 ? "" : "s"} at ${s.sites} site${s.sites === 1 ? "" : "s"} · Meraki MV from the Meraki API, other makes from the store agents` : "Security cameras across the fleet"} />
      {error && <p role="alert" className="mb-4 border-l-2 border-sev-critical bg-sev-critical/10 px-3 py-2 text-sm">Couldn't load cameras: {error}</p>}

      {s && (
        <div className="grid grid-cols-2 gap-3 md:grid-cols-5">
          <Stat label="Online" value={s.online} note={`of ${s.total}`} />
          {tile("offline", <Stat label="Offline" value={s.offline} accent={s.offline ? SEV_TEXT.HIGH : undefined} note="Not recording, or a fault" />)}
          {tile("wrong_vlan", <Stat label="Wrong VLAN" value={s.wrong_vlan} accent={s.wrong_vlan ? SEV_TEXT.HIGH : undefined} note="Off the camera VLAN" />)}
          {tile("kev", <Stat label="Exploited flaw" value={s.with_kev} accent={s.with_kev ? SEV_TEXT.CRITICAL : undefined} note="Firmware on CISA's KEV list" />)}
          {tile("problems", <Stat label="Need attention" value={(data?.cameras ?? []).filter((c) => c.health === "offline" || c.health === "alerting" || c.wrong_vlan || c.open_findings || c.approval === "PENDING_APPROVAL").length} note="Any of the above, or unapproved" />)}
        </div>
      )}

      <Panel className="mt-4" bodyClass="overflow-x-auto"
        title={`Cameras${data ? ` (${shown.length}${shown.length !== data.cameras.length ? ` of ${data.cameras.length}` : ""})` : ""}`}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <input type="search" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search name, IP, MAC, make…"
              aria-label="Search cameras" className={`${searchInput} py-1 text-xs`} />
            <select aria-label="Site" value={site} onChange={(e) => setSite(e.target.value)} className={`${searchInput} py-1 text-xs`}>
              <option value="">All sites</option>
              {sites.map((x) => <option key={x} value={x}>{x}</option>)}
            </select>
          </div>
        }>
        {data === null ? <p className="px-4 py-3 text-sm text-ink-faint">Loading…</p> : data.cameras.length === 0 ? (
          <div className="p-4">
            <EmptyState title="No cameras found yet">
              Meraki MV cameras appear after the Meraki sync. Other makes (Hikvision, Dahua, Axis, Hanwha and more) appear when a store agent sees them, or when you approve a device with the Security Camera role.
            </EmptyState>
          </div>
        ) : shown.length === 0 ? <p className="px-4 py-3 text-sm text-ink-faint">No cameras match.</p> : (
          <table className="w-full text-sm">
            <thead className="border-b border-line">
              <tr><th className={th}>Health</th><th className={th}>Camera</th><th className={th}>Site</th><th className={th}>Make</th>
                <th className={th}>Firmware</th><th className={th}>VLAN</th><th className={`${th} text-right`}>Findings</th><th className={th}>Last seen</th><th className={th}>Action</th></tr>
            </thead>
            <tbody>
              {shown.map((c) => {
                const prof = c.site_id.startsWith("DEMO-") && !profiles.real.length ? profiles.demo : profiles.real;
                const target = c.camera_vlans[0];
                return (
                  <tr key={c.asset_id} className="border-b border-line/70 last:border-0">
                    <td className={td}><HealthTag c={c} offlineMinutes={data.offline_minutes} /></td>
                    <td className={`${td} whitespace-nowrap`}>
                      <div>{c.hostname || <span className="text-ink-faint">no name</span>}{c.approval === "PENDING_APPROVAL" && <span className="ml-2"><ApprovalTag status={c.approval} /></span>}</div>
                      <div className="font-mono text-xs text-ink-muted">{c.ip_address} · {c.mac_address}</div>
                    </td>
                    <td className={td}><a href={href("sites", c.site_id)} className="whitespace-nowrap font-mono text-xs hover:underline">{c.site_id}</a></td>
                    <td className={`${td} text-xs`}>
                      {c.source === "meraki" ? <>Cisco Meraki {c.model}</> : c.make}
                      <div className="text-ink-faint">{c.source === "meraki" ? "Meraki API" : "Seen by store agent"}</div>
                    </td>
                    <td className={`${td} whitespace-nowrap font-mono text-xs text-ink-muted`}>{c.firmware ?? <span className="text-ink-faint">unknown</span>}</td>
                    <td className={`${td} whitespace-nowrap text-xs`}>
                      {c.vlan_id ?? <span className="text-ink-faint">unknown</span>}
                      {c.wrong_vlan && <span className="ml-2"><Tag tone="warn" title={`Cameras belong on VLAN ${c.camera_vlans.join(", ")}`}>Wrong VLAN</Tag></span>}
                    </td>
                    <td className={`${td} text-right tabular-nums`}>
                      {c.open_findings ? (
                        <a href={href("sites", c.site_id)} className="hover:underline" title="Open findings are listed on the store page">
                          {c.open_findings}{c.kev_findings > 0 && <span className="ml-1"><Tag tone="kev">KEV</Tag></span>}
                        </a>
                      ) : <span className="text-ink-faint">0</span>}
                    </td>
                    <td className={`${td} whitespace-nowrap text-xs text-ink-muted`} title={c.last_seen ?? undefined}>{ago(c.last_seen)}</td>
                    <td className={`${td} whitespace-nowrap`}>
                      {c.vlan_change ? (
                        <VlanButton asset={{ id: c.asset_id, hostname: c.hostname, mac_address: c.mac_address, vlan_id: c.vlan_id }}
                          existing={c.vlan_change} profiles={prof} onDone={() => undefined} />
                      ) : c.wrong_vlan && c.source === "agent" && target !== undefined ? (
                        <VlanButton asset={{ id: c.asset_id, hostname: c.hostname, mac_address: c.mac_address, vlan_id: c.vlan_id }}
                          profiles={prof.filter((p) => p.vlan === target)} label={`Move to VLAN ${target}…`}
                          preset={{ vlan: target, reason: `Camera on VLAN ${c.vlan_id}; cameras belong on VLAN ${target}` }}
                          onDone={() => { setTick((t) => t + 1); fleet.refresh(); }} />
                      ) : null}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </Panel>
      <p className="mt-3 text-xs text-ink-faint">
        Camera VLAN moves wait for an admin on the <a href={href("vlans")} className="text-accent-strong hover:underline">VLAN changes</a> page.
        A camera on the wrong VLAN, or one that goes dark, also shows in <a href={hrefQ(["overwatch"], { source: "cameras" })} className="text-accent-strong hover:underline">Overwatch</a>.
      </p>
    </>
  );
}
