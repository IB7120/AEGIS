import { useCallback, useEffect, useMemo, useState } from "react";
import { ago, getJson, postJson, type Severity } from "../api";
import { href, hashQuery, hrefQ, replaceHashQuery } from "../router";
import { EmptyState, PageHeader, Panel, SEV_TEXT, SeverityTag, Stat, Tag, searchInput, td, th } from "../components/ui";

// One ranked list of what to fix first, across every source AEGIS watches: its own
// scans, Meraki firmware, the SentinelOne / NinjaOne cross-checks, attack watch, with news attached.
// The hub ranks; this page shows the order and lets you narrow it.
type Source = "aegis" | "meraki" | "crosscheck" | "cameras" | "attackwatch";

interface NewsRef { title: string; url: string | null; source: string; published_at: string | null }

export interface Priority {
  key: string;
  rank: number;
  kind: "vulnerability" | "tool_gap" | "attack";
  source: Source;
  rule?: string;
  severity: Severity;
  score: number;
  title: string;
  detail: string;
  cve_ids: string[];
  kev: boolean;
  epss: number;
  patch_available: boolean | null;
  site_ids: string[];
  devices: number;
  roles?: string[];
  packages?: string[];
  device?: { hostname: string | null; mac_address: string | null; asset_id: number | null };
  seen_by?: { aegis?: boolean; sentinelone?: boolean; ninjaone?: boolean };
  attack?: {
    id: number; source_ip: string | null; samples: string[]; user_agents: string[];
    blocked_until: string | null; first_seen: string; last_seen: string; hits: number;
  };
  next_step: string;
  news: NewsRef[];
}

interface SourceHealth { source: string; devices: number; last_pull: string | null }

const SOURCE_LABEL: Record<Source, string> = {
  aegis: "AEGIS scan", meraki: "Meraki firmware", crosscheck: "Tool gap", cameras: "Cameras", attackwatch: "Attack watch",
};
const SOURCES: Source[] = ["attackwatch", "aegis", "meraki", "crosscheck", "cameras"];
const SOURCE_NOTE: Record<Source, string> = {
  aegis: "Packages, Windows builds & routers the hub scanned",
  meraki: "Switch, AP & MX firmware from the Meraki API",
  crosscheck: "Where SentinelOne, NinjaOne & AEGIS disagree",
  cameras: "Cameras that are dark or on the wrong VLAN",
  attackwatch: "Scanners probing the hub, scans inside stores, stolen passwords",
};
const TOOL_LABEL: Record<string, string> = { aegis: "AEGIS", sentinelone: "SentinelOne", ninjaone: "NinjaOne" };

function SeenBy({ seen }: { seen: NonNullable<Priority["seen_by"]> }) {
  return (
    <div className="flex flex-wrap gap-1">
      {(["aegis", "sentinelone", "ninjaone"] as const).map((s) => (
        <span key={s} title={seen[s] ? `${TOOL_LABEL[s]} has this device` : `${TOOL_LABEL[s]} has no record`}
          className={`inline-block border px-1.5 py-px text-[10px] font-semibold uppercase tracking-wider ${
            seen[s] ? "border-line-strong text-ink-muted" : "border-sev-high/60 text-sev-high line-through"}`}>
          {TOOL_LABEL[s]}
        </span>
      ))}
    </div>
  );
}

function AttackDetail({ p, onDone }: { p: Priority; onDone: () => void }) {
  const a = p.attack!;
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const dismiss = async () => {
    setBusy(true);
    try {
      await postJson(`/api/v1/attackwatch/${a.id}/dismiss`, {});
      onDone();
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <>
      <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5 text-xs">
        {a.source_ip && <><dt className="text-ink-faint">From</dt><dd className="font-mono text-ink-muted">{a.source_ip}</dd></>}
        {p.device?.mac_address && <><dt className="text-ink-faint">MAC</dt><dd className="font-mono text-ink-muted">{p.device.mac_address}</dd></>}
        <dt className="text-ink-faint">Seen</dt><dd className="text-ink-muted">{a.hits} times, first {ago(a.first_seen)}, last {ago(a.last_seen)}</dd>
        {a.blocked_until && <><dt className="text-ink-faint">Blocked</dt><dd className="text-sev-high">API refused until {new Date(a.blocked_until).toLocaleTimeString()}</dd></>}
        {a.user_agents.length > 0 && <><dt className="text-ink-faint">User-Agent</dt><dd className="break-all font-mono text-ink-muted">{a.user_agents.join(" | ")}</dd></>}
      </dl>
      {a.samples.length > 0 && (
        <pre className="max-h-40 overflow-auto bg-panel-2 p-2 font-mono text-[11px] text-ink-muted">{a.samples.join("\n")}</pre>
      )}
      <div className="flex items-center gap-3">
        <button type="button" disabled={busy} onClick={dismiss}
          className="border border-line-strong px-2 py-1 text-xs hover:bg-panel-2 disabled:opacity-50">
          {a.blocked_until ? "Dismiss & unblock" : "Dismiss"}
        </button>
        {err && <span role="alert" className="text-xs text-sev-critical">{err}</span>}
      </div>
    </>
  );
}

function Detail({ p, onDone }: { p: Priority; onDone: () => void }) {
  return (
    <div className="mt-2 space-y-2 border-l-2 border-line-strong pl-3 text-sm">
      {p.kind === "attack" ? <AttackDetail p={p} onDone={onDone} /> : p.kind === "tool_gap" ? <p className="text-ink-muted">{p.detail}</p> : (
        <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5 text-xs">
          {p.roles && p.roles.length > 0 && <><dt className="text-ink-faint">Device types</dt><dd className="text-ink-muted">{p.roles.join(", ")}</dd></>}
          {p.packages && p.packages.length > 0 && <><dt className="text-ink-faint">Affected</dt><dd className="text-ink-muted">{p.packages.join(", ")}</dd></>}
          <dt className="text-ink-faint">EPSS</dt><dd className="text-ink-muted">{(p.epss * 100).toFixed(1)}% chance of exploitation in the next 30 days</dd>
          <dt className="text-ink-faint">Stores</dt>
          <dd>{p.site_ids.map((s, i) => <span key={s}>{i > 0 && ", "}<a href={href("sites", s)} className="font-mono text-accent-strong hover:underline">{s}</a></span>)}</dd>
        </dl>
      )}
      {p.seen_by && p.source === "crosscheck" && <SeenBy seen={p.seen_by} />}
      {p.source === "cameras" && (
        <p className="text-xs"><a href={hrefQ(["cameras"], { site: p.site_ids[0] })} className="text-accent-strong hover:underline">
          {p.rule === "camera_wrong_vlan" ? "Move it on the Cameras page" : "Open the Cameras page"}</a></p>
      )}
      <p><span className="text-[11px] font-semibold uppercase tracking-wider text-ink-muted">Next step </span>{p.next_step}</p>
      {p.news.length > 0 && (
        <div>
          <div className="text-[11px] font-semibold uppercase tracking-wider text-ink-muted">In the news</div>
          <ul className="mt-1 space-y-0.5">
            {p.news.map((n) => (
              <li key={`${n.source}-${n.title}`} className="text-xs">
                {n.url ? <a href={n.url} target="_blank" rel="noreferrer noopener" className="text-accent-strong hover:underline">{n.title}</a> : n.title}
                <span className="text-ink-faint"> · {n.source} · {ago(n.published_at)}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
      {p.kind === "vulnerability" && p.cve_ids[0] && (
        <a href={hrefQ(["alerts"], { q: p.cve_ids[0] })} className="text-xs text-accent-strong hover:underline">Open the alert & AI remediation</a>
      )}
    </div>
  );
}

export default function Overwatch() {
  const [items, setItems] = useState<Priority[] | null>(null);
  const [sources, setSources] = useState<SourceHealth[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [source, setSource] = useState<string>(() => hashQuery().get("source") ?? "");
  const [kevOnly, setKevOnly] = useState(() => hashQuery().get("kev") === "1");
  const [q, setQ] = useState(() => hashQuery().get("q") ?? "");
  const [open, setOpen] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const [p, s] = await Promise.all([
        getJson<Priority[]>("/api/v1/overwatch/priorities"),
        getJson<SourceHealth[]>("/api/v1/overwatch/sources"),
      ]);
      setItems(p);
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
    if (source) p.set("source", source);
    if (kevOnly) p.set("kev", "1");
    if (q) p.set("q", q);
    replaceHashQuery(p);
  }, [source, kevOnly, q]);

  const all = items ?? [];
  const shown = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return all.filter((p) => (!source || p.source === source) && (!kevOnly || p.kev) && (!needle ||
      [p.title, p.detail, p.device?.hostname, p.device?.mac_address, ...p.site_ids, ...p.cve_ids, ...(p.packages ?? [])]
        .some((v) => v?.toLowerCase().includes(needle))));
  }, [all, source, kevOnly, q]);

  const critical = all.filter((p) => p.severity === "CRITICAL").length;
  const kev = all.filter((p) => p.kev).length;
  const gaps = all.filter((p) => p.source === "crosscheck").length;
  const attacks = all.filter((p) => p.kind === "attack").length;
  const inNews = all.filter((p) => p.news.length > 0).length;
  const sites = new Set(all.flatMap((p) => p.site_ids)).size;
  const count = (s: Source) => all.filter((p) => p.source === s).length;

  return (
    <>
      <PageHeader title="Overwatch"
        subtitle={`What to fix first across the fleet · ${all.length} open item${all.length === 1 ? "" : "s"} at ${sites} site${sites === 1 ? "" : "s"}, ranked by risk`} />

      {error && <div role="alert" className="mb-4 border-l-2 border-sev-high bg-sev-high/10 px-3 py-2 text-sm">Couldn't load overwatch data: {error}</div>}

      <div className="grid grid-cols-2 gap-3 md:grid-cols-5">
        <button type="button" onClick={() => setSource(source === "attackwatch" ? "" : "attackwatch")} aria-pressed={source === "attackwatch"}
          className={`h-full text-left [&>*]:h-full ${source === "attackwatch" ? "outline outline-2 outline-accent" : ""}`}>
          <Stat label="Attacks" value={attacks} accent={attacks ? SEV_TEXT.CRITICAL : undefined} note="Probes, store scans, stolen logins" />
        </button>
        <Stat label="Critical" value={critical} accent={critical ? SEV_TEXT.CRITICAL : undefined} note="Fix today" />
        <button type="button" onClick={() => setKevOnly(!kevOnly)} aria-pressed={kevOnly}
          className={`h-full text-left [&>*]:h-full ${kevOnly ? "outline outline-2 outline-accent" : ""}`}>
          <Stat label="Exploited in the wild" value={kev} accent={kev ? SEV_TEXT.CRITICAL : undefined} note="On CISA's KEV list" />
        </button>
        <button type="button" onClick={() => setSource(source === "crosscheck" ? "" : "crosscheck")} aria-pressed={source === "crosscheck"}
          className={`h-full text-left [&>*]:h-full ${source === "crosscheck" ? "outline outline-2 outline-accent" : ""}`}>
          <Stat label="Tool gaps" value={gaps} accent={gaps ? SEV_TEXT.HIGH : undefined} note="SentinelOne & NinjaOne cross-checks" />
        </button>
        <Stat label="In the news" value={inNews} note="Last 30 days, by CVE" to={href("news")} />
      </div>

      <div className="mt-4 grid gap-4 xl:grid-cols-4">
        <Panel title="Priority list, worst first" className="xl:col-span-3" bodyClass=""
          actions={
            <div className="flex flex-wrap items-center gap-2">
              <select aria-label="Source" value={source} onChange={(e) => setSource(e.target.value)} className={`${searchInput} py-1`}>
                <option value="">All sources</option>
                {SOURCES.map((s) => <option key={s} value={s}>{SOURCE_LABEL[s]} ({count(s)})</option>)}
              </select>
              <input aria-label="Search priorities" placeholder="CVE, store, host or package" className={`${searchInput} w-56`}
                value={q} onChange={(e) => setQ(e.target.value)} />
            </div>
          }>
          {items === null ? (
            <div className="p-4 text-sm text-ink-muted">Loading…</div>
          ) : shown.length === 0 ? (
            <div className="p-4"><EmptyState title={all.length ? "Nothing matches" : "Nothing open"}>
              {all.length ? "Change the filter or search." : "No open vulnerabilities, tool gaps or attacks across the fleet."}
            </EmptyState></div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead className="border-b border-line">
                  <tr>
                    <th className={`${th} text-right`}>#</th><th className={th}>Tier</th><th className={`${th} text-right`}>Score</th>
                    <th className={th}>Item</th><th className={th}>Source</th><th className={`${th} text-right`}>Stores</th><th className={`${th} text-right`}>Devices</th>
                  </tr>
                </thead>
                <tbody>
                  {shown.map((p) => {
                    const isOpen = open === p.key;
                    return (
                      <tr key={p.key} className="border-b border-line/70 align-top last:border-0">
                        <td className={`${td} text-right tabular-nums text-ink-faint`}>{p.rank}</td>
                        <td className={td}><SeverityTag severity={p.severity} /></td>
                        <td className={`${td} text-right font-semibold tabular-nums ${SEV_TEXT[p.severity]}`}>{Math.round(p.score)}</td>
                        <td className={td}>
                          <button type="button" className="text-left text-ink hover:underline" aria-expanded={isOpen}
                            onClick={() => setOpen(isOpen ? null : p.key)}>{p.title}</button>
                          <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-xs text-ink-faint">
                            {p.cve_ids.map((c) => <span key={c} className="font-mono">{c}</span>)}
                            {p.kev && <Tag tone="kev" title="On the CISA Known Exploited Vulnerabilities list">KEV</Tag>}
                            {p.patch_available === false && <Tag tone="warn">No patch</Tag>}
                            {p.news.length > 0 && <Tag title="Named in a news story in the last 30 days">News</Tag>}
                            {p.device && <span>{p.device.hostname ?? p.device.mac_address}</span>}
                          </div>
                          {isOpen && <Detail p={p} onDone={load} />}
                        </td>
                        <td className={`${td} whitespace-nowrap text-xs text-ink-muted`}>{SOURCE_LABEL[p.source]}</td>
                        <td className={`${td} whitespace-nowrap text-right tabular-nums`}>
                          {p.site_ids.length === 1 && p.site_ids[0] === "HUB"
                            ? <span className="font-mono text-xs text-ink-muted" title="The AEGIS hub itself">HUB</span>
                            : p.site_ids.length === 1
                            ? <a href={href("sites", p.site_ids[0])} className="font-mono text-xs text-accent-strong hover:underline">{p.site_ids[0]}</a>
                            : p.site_ids.length}
                        </td>
                        <td className={`${td} text-right tabular-nums text-ink-muted`}>{p.devices}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </Panel>

        <Panel title="What AEGIS watches">
          <ul className="space-y-3 text-sm">
            {SOURCES.map((s) => (
              <li key={s}>
                <div className="flex items-center justify-between">
                  <span className="text-ink">{SOURCE_LABEL[s]}</span>
                  <span className="tabular-nums text-ink-muted">{count(s)} open</span>
                </div>
                <div className="text-xs text-ink-faint">{SOURCE_NOTE[s]}</div>
              </li>
            ))}
            {sources.map((s) => (
              <li key={s.source} className="text-xs text-ink-faint">
                {TOOL_LABEL[s.source] ?? s.source}: {s.devices} devices · read-only · last pull {ago(s.last_pull)}
              </li>
            ))}
            <li className="border-t border-line pt-3 text-xs text-ink-faint">
              Ranked by the same risk score as fleet alerts: CISA KEV, EPSS, exposure & device criticality. AEGIS reads the
              other consoles; fixes happen in SentinelOne, NinjaOne or Meraki.
            </li>
          </ul>
        </Panel>
      </div>
    </>
  );
}
