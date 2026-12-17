import { useCallback, useEffect, useMemo, useState } from "react";
import { ago, getJson, SEVERITIES, type Severity } from "../api";
import { href, hashQuery, replaceHashQuery } from "../router";
import { EmptyState, PageHeader, Panel, SEV_TEXT, SeverityTag, Stat, Tag, searchInput, td, th } from "../components/ui";

// Cross-checks between what AEGIS sees on each store network and what SentinelOne and
// NinjaOne report. The hub computes the gaps; this page only lists them.
export interface Gap {
  rule: string;
  severity: Severity;
  site_id: string;
  title: string;
  detail: string;
  next_step: string;
  hostname: string | null;
  mac_address: string | null;
  asset_id: number | null;
  seen_by: { aegis?: boolean; sentinelone?: boolean; ninjaone?: boolean };
  cve_ids: string[];
}

interface SourceHealth {
  source: string;
  devices: number;
  last_pull: string | null;
}

const RULES: { id: string; label: string; note: string }[] = [
  { id: "no_edr", label: "No SentinelOne agent", note: "PCs on the network, unprotected" },
  { id: "kev_unpatched", label: "Exploited bug unpatched", note: "NinjaOne patch failing 7+ days" },
  { id: "edr_silent", label: "Agent gone quiet", note: "SentinelOne silent 72 h+" },
  { id: "unmanaged", label: "Unknown to every tool", note: "Unapproved & unmanaged" },
  { id: "not_on_network", label: "Ghost in NinjaOne", note: "Not seen on any store network" },
];
const RULE_LABEL = Object.fromEntries(RULES.map((r) => [r.id, r.label]));
const SOURCE_LABEL: Record<string, string> = { aegis: "AEGIS", sentinelone: "SentinelOne", ninjaone: "NinjaOne" };

function SeenBy({ seen }: { seen: Gap["seen_by"] }) {
  return (
    <div className="flex flex-wrap gap-1">
      {(["aegis", "sentinelone", "ninjaone"] as const).map((s) => (
        <span key={s} title={seen[s] ? `${SOURCE_LABEL[s]} has this device` : `${SOURCE_LABEL[s]} has no record`}
          className={`inline-block border px-1.5 py-px text-[10px] font-semibold uppercase tracking-wider ${
            seen[s] ? "border-line-strong text-ink-muted" : "border-sev-high/60 text-sev-high line-through"}`}>
          {SOURCE_LABEL[s]}
        </span>
      ))}
    </div>
  );
}

export default function Overwatch() {
  const [gaps, setGaps] = useState<Gap[] | null>(null);
  const [sources, setSources] = useState<SourceHealth[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [rule, setRule] = useState(() => hashQuery().get("rule") ?? "");
  const [q, setQ] = useState(() => hashQuery().get("q") ?? "");
  const [open, setOpen] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const [g, s] = await Promise.all([
        getJson<Gap[]>("/api/v1/overwatch/gaps"),
        getJson<SourceHealth[]>("/api/v1/overwatch/sources"),
      ]);
      setGaps(g);
      setSources(s);
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, []);

  useEffect(() => {
    load();
    const t = window.setInterval(load, 60_000);
    return () => window.clearInterval(t);
  }, [load]);

  useEffect(() => {
    const p = new URLSearchParams();
    if (rule) p.set("rule", rule);
    if (q) p.set("q", q);
    replaceHashQuery(p);
  }, [rule, q]);

  const all = gaps ?? [];
  const shown = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return all.filter((g) => (!rule || g.rule === rule) && (!needle ||
      [g.site_id, g.hostname, g.mac_address, g.title, ...g.cve_ids].some((v) => v?.toLowerCase().includes(needle))));
  }, [all, rule, q]);
  const byRule = (id: string) => all.filter((g) => g.rule === id).length;
  const sitesHit = new Set(all.map((g) => g.site_id)).size;
  const worst = (id: string): Severity | undefined =>
    SEVERITIES.find((s) => all.some((g) => g.rule === id && g.severity === s));

  return (
    <>
      <PageHeader title="Overwatch"
        subtitle={`Gaps between AEGIS, SentinelOne & NinjaOne · ${all.length} open across ${sitesHit} site${sitesHit === 1 ? "" : "s"}`} />

      {error && <div role="alert" className="mb-4 border-l-2 border-sev-high bg-sev-high/10 px-3 py-2 text-sm">Couldn't load overwatch data: {error}</div>}

      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-5">
        {RULES.map((r) => {
          const n = byRule(r.id);
          const sev = worst(r.id);
          return (
            <button key={r.id} type="button" onClick={() => setRule(rule === r.id ? "" : r.id)} aria-pressed={rule === r.id}
              className={`h-full text-left [&>*]:h-full ${rule === r.id ? "outline outline-2 outline-accent" : ""}`}>
              <Stat label={r.label} value={n} accent={n && sev ? SEV_TEXT[sev] : undefined} note={r.note} />
            </button>
          );
        })}
      </div>

      <div className="mt-4 grid gap-4 xl:grid-cols-4">
        <Panel title="Gaps, worst first" className="xl:col-span-3" bodyClass=""
          actions={
            <div className="flex items-center gap-2">
              {rule && <button className="text-xs text-accent-strong hover:underline" onClick={() => setRule("")}>Clear filter</button>}
              <input aria-label="Search gaps" placeholder="Site, host, MAC or CVE" className={`${searchInput} w-56`}
                value={q} onChange={(e) => setQ(e.target.value)} />
            </div>
          }>
          {gaps === null ? (
            <div className="p-4 text-sm text-ink-muted">Loading…</div>
          ) : shown.length === 0 ? (
            <div className="p-4"><EmptyState title={all.length ? "No gaps match" : "No gaps"}>
              {all.length ? "Change the filter or search." : "Every device AEGIS sees is covered by SentinelOne & patched by NinjaOne."}
            </EmptyState></div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead className="border-b border-line">
                  <tr><th className={th}>Tier</th><th className={th}>Gap</th><th className={th}>Site</th><th className={th}>Device</th><th className={th}>Seen by</th></tr>
                </thead>
                <tbody>
                  {shown.map((g, i) => {
                    const key = `${g.rule}-${g.site_id}-${g.hostname ?? g.mac_address ?? i}`;
                    const isOpen = open === key;
                    return (
                      <tr key={key} className="border-b border-line/70 align-top last:border-0">
                        <td className={td}><SeverityTag severity={g.severity} /></td>
                        <td className={td}>
                          <button type="button" className="text-left text-ink hover:underline" aria-expanded={isOpen}
                            onClick={() => setOpen(isOpen ? null : key)}>{g.title}</button>
                          <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-xs text-ink-faint">
                            <span>{RULE_LABEL[g.rule] ?? g.rule}</span>
                            {g.cve_ids.map((c) => <Tag key={c} tone="kev" title="On the CISA Known Exploited Vulnerabilities list">{c} · KEV</Tag>)}
                          </div>
                          {isOpen && (
                            <div className="mt-2 space-y-2 border-l-2 border-line-strong pl-3 text-sm">
                              <p className="text-ink-muted">{g.detail}</p>
                              <p><span className="text-[11px] font-semibold uppercase tracking-wider text-ink-muted">Next step </span>{g.next_step}</p>
                            </div>
                          )}
                        </td>
                        <td className={`${td} whitespace-nowrap font-mono text-xs`}>
                          <a href={href("sites", g.site_id)} className="text-accent-strong hover:underline">{g.site_id}</a>
                        </td>
                        <td className={td}>
                          <div className="text-ink">{g.hostname ?? "unnamed"}</div>
                          <div className="font-mono text-[11px] text-ink-faint">{g.mac_address}</div>
                        </td>
                        <td className={td}><SeenBy seen={g.seen_by} /></td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </Panel>

        <Panel title="Sources">
          <ul className="space-y-3 text-sm">
            <li>
              <div className="text-ink">AEGIS store agents</div>
              <div className="text-xs text-ink-faint">Passive ARP, DHCP & mDNS; own CVE scans</div>
            </li>
            {sources.map((s) => (
              <li key={s.source}>
                <div className="flex items-center justify-between">
                  <span className="text-ink">{SOURCE_LABEL[s.source] ?? s.source}</span>
                  <span className="tabular-nums text-ink-muted">{s.devices} devices</span>
                </div>
                <div className="text-xs text-ink-faint">Read-only · last pull {ago(s.last_pull)}</div>
              </li>
            ))}
            <li className="border-t border-line pt-3 text-xs text-ink-faint">
              AEGIS only reads these consoles. Fixes happen in SentinelOne, NinjaOne or Meraki.
            </li>
          </ul>
        </Panel>
      </div>
    </>
  );
}
