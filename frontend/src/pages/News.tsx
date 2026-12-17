import { useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import { ago, getJson, Unauthorized } from "../api";
import { hashQuery, hrefQ, replaceHashQuery } from "../router";
import { Button, EmptyState, PageHeader, Panel, Stat, Tag, searchInput } from "../components/ui";

// New vulnerability advisories & security reporting, read by the hub every 30 minutes
// from a fixed list of sources. The hub checks each item against the fleet: a CVE that
// is open on a device is a hit; a product the fleet runs is a lead worth reading.
type Relevance = "fleet" | "product" | "none";

interface NewsItem {
  id: number;
  source: string;
  title: string;
  url: string | null;
  summary: string;
  published_at: string | null;
  cve_ids: string[];
  kev_cves: string[];
  fleet: { cves: string[]; devices: number; sites: string[] } | null;
  products: { label: string; devices: number }[];
  relevance: Relevance;
}

interface NewsSource {
  id: string;
  name: string;
  kind: "exploited" | "government" | "vendor" | "news";
  home: string;
  enabled: boolean;
  stored: number;
  last_attempt: string | null;
  last_success: string | null;
  last_error: string | null;
}

interface NewsResponse {
  items: NewsItem[];
  total: number;
  sources: NewsSource[];
  watching: { label: string; devices: number }[];
}

const KIND_LABEL: Record<NewsSource["kind"], string> = {
  exploited: "Exploited in the wild",
  government: "Government",
  vendor: "Vendor advisories",
  news: "Security press",
};
const KINDS = Object.keys(KIND_LABEL) as NewsSource["kind"][];

const VIEWS: { id: "all" | "touches" | "fleet"; label: string }[] = [
  { id: "all", label: "Everything" },
  { id: "touches", label: "Touches our fleet" },
  { id: "fleet", label: "Open on our devices" },
];
type View = (typeof VIEWS)[number]["id"];

const DAY_OPTIONS = [1, 7, 14, 30, 45];

function sourceName(sources: NewsSource[], id: string): string {
  return sources.find((s) => s.id === id)?.name ?? id;
}

function rowEdge(item: NewsItem): string {
  if (item.fleet && item.kev_cves.some((c) => item.fleet!.cves.includes(c))) return "border-l-sev-critical";
  if (item.fleet) return "border-l-sev-high";
  if (item.kev_cves.length) return "border-l-sev-medium";
  return "border-l-transparent";
}

function NewsRow({ item, sources }: { item: NewsItem; sources: NewsSource[] }) {
  const [open, setOpen] = useState(false);
  const fleetCves = new Set(item.fleet?.cves ?? []);
  const otherCves = item.cve_ids.filter((c) => !fleetCves.has(c));
  const when = item.published_at ? new Date(item.published_at) : null;
  return (
    <li className={`border-b border-l-2 border-b-line/70 px-4 py-3 last:border-b-0 ${rowEdge(item)}`}>
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-[11px] text-ink-faint">
        <span className="font-semibold uppercase tracking-wider text-ink-muted">{sourceName(sources, item.source)}</span>
        <span aria-hidden>·</span>
        <time dateTime={item.published_at ?? undefined} title={when?.toLocaleString()}>{ago(item.published_at)}</time>
      </div>
      <div className="mt-1 text-sm leading-snug">
        {item.url ? (
          <a href={item.url} target="_blank" rel="noopener noreferrer" className="text-ink hover:underline">
            {item.title}<span className="sr-only"> (opens the source in a new tab)</span>
          </a>
        ) : (
          <span className="text-ink">{item.title}</span>
        )}
      </div>

      {item.fleet && (
        <div className="mt-2 border border-sev-high/50 bg-sev-high/10 px-2.5 py-1.5 text-xs text-ink">
          <span className="font-semibold">Open on {item.fleet.devices} device{item.fleet.devices === 1 ? "" : "s"}</span>
          {" at "}{item.fleet.sites.length} site{item.fleet.sites.length === 1 ? "" : "s"}
          {" · "}
          {item.fleet.cves.map((c, i) => (
            <span key={c}>
              {i > 0 && ", "}
              <a href={hrefQ(["alerts"], { q: c, status: "all" })} className="font-mono text-accent-strong hover:underline">{c}</a>
            </span>
          ))}
          <span className="text-ink-muted">{" "}({item.fleet.sites.slice(0, 4).join(", ")}{item.fleet.sites.length > 4 ? ", …" : ""})</span>
        </div>
      )}

      <div className="mt-2 flex flex-wrap items-center gap-1.5">
        {item.kev_cves.map((c) => (
          <Tag key={c} tone="kev" title="On CISA's Known Exploited Vulnerabilities list">{c} · KEV</Tag>
        ))}
        {otherCves.filter((c) => !item.kev_cves.includes(c)).slice(0, 6).map((c) => <Tag key={c}>{c}</Tag>)}
        {otherCves.length > 6 && <span className="text-[11px] text-ink-faint">+{otherCves.length - 6} more</span>}
        {item.products.map((p) => (
          <Tag key={p.label} tone="warn" title={`The fleet runs ${p.label} on ${p.devices} device${p.devices === 1 ? "" : "s"}. News rarely names versions, so check the source.`}>
            {p.label} · {p.devices}
          </Tag>
        ))}
        {item.summary && (
          <button type="button" onClick={() => setOpen(!open)} aria-expanded={open}
            className="ml-auto text-[11px] text-accent-strong hover:underline">{open ? "Hide summary" : "Summary"}</button>
        )}
      </div>
      {open && <p className="mt-2 border-l-2 border-line-strong pl-3 text-sm text-ink-muted">{item.summary}</p>}
    </li>
  );
}

export default function News({ onLogout }: { onLogout?: () => void }) {
  const initial = hashQuery();
  const [data, setData] = useState<NewsResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [days, setDays] = useState(() => Number(initial.get("days")) || 14);
  const [view, setView] = useState<View>(() => (VIEWS.some((v) => v.id === initial.get("view")) ? initial.get("view") as View : "all"));
  const [source, setSource] = useState(() => initial.get("source") ?? "");
  const [q, setQ] = useState(() => initial.get("q") ?? "");
  const [refreshing, setRefreshing] = useState(false);
  const [refreshNote, setRefreshNote] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      setData(await getJson<NewsResponse>(`/api/v1/news?days=${days}&limit=1000`));
      setError(null);
    } catch (e) {
      if (e instanceof Unauthorized) onLogout?.();
      setError(e instanceof Error ? e.message : String(e));
    }
  }, [days, onLogout]);

  useEffect(() => {
    load();
    const t = window.setInterval(load, 5 * 60_000);
    return () => window.clearInterval(t);
  }, [load]);

  useEffect(() => {
    const p = new URLSearchParams();
    if (view !== "all") p.set("view", view);
    if (source) p.set("source", source);
    if (days !== 14) p.set("days", String(days));
    if (q) p.set("q", q);
    replaceHashQuery(p);
  }, [view, source, days, q]);

  const refreshNow = async () => {
    setRefreshing(true);
    setRefreshNote(null);
    try {
      const resp = await fetch("/api/v1/news/refresh", { method: "POST" });
      if (resp.status === 429) setRefreshNote("Feeds were read under a minute ago.");
      else if (!resp.ok) setRefreshNote(`The hub returned HTTP ${resp.status}.`);
      else {
        const body = (await resp.json()) as { new: number; failed: string[] };
        setRefreshNote(`${body.new} new item${body.new === 1 ? "" : "s"}` +
          (body.failed.length ? `; ${body.failed.length} source${body.failed.length === 1 ? "" : "s"} failed` : ""));
      }
      await load();
    } catch {
      setRefreshNote("The hub didn't answer.");
    } finally {
      setRefreshing(false);
    }
  };

  const items = data?.items ?? [];
  const sources = data?.sources ?? [];
  const shown = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return items.filter((i) =>
      (view === "all" || (view === "fleet" ? i.relevance === "fleet" : i.relevance !== "none")) &&
      (!source || i.source === source) &&
      (!needle || [i.title, i.summary, ...i.cve_ids, ...i.products.map((p) => p.label)].some((v) => v.toLowerCase().includes(needle))));
  }, [items, view, source, q]);

  const dayAgo = Date.now() - 86_400_000;
  const fleetHits = items.filter((i) => i.relevance === "fleet").length;
  const leads = items.filter((i) => i.relevance === "product").length;
  const kevAdded = items.filter((i) => i.source === "cisa_kev").length;
  const lastDay = items.filter((i) => i.published_at && new Date(i.published_at).getTime() >= dayAgo).length;
  const lastRead = sources.map((s) => s.last_success).filter(Boolean).sort().pop() ?? null;
  const failing = sources.filter((s) => s.enabled && s.last_error);

  const statButton = (target: View, body: ReactNode) => (
    <button type="button" onClick={() => setView(view === target ? "all" : target)} aria-pressed={view === target}
      className={`h-full text-left [&>*]:h-full ${view === target ? "outline outline-2 outline-accent" : ""}`}>{body}</button>
  );

  return (
    <>
      <PageHeader title="Vulnerability news"
        subtitle={`New advisories & security reporting from ${sources.filter((s) => s.enabled).length || "the listed"} sources, checked against the fleet · last read ${ago(lastRead)}`}
        actions={
          <>
            {refreshNote && <span role="status" className="text-xs text-ink-muted">{refreshNote}</span>}
            <Button onClick={refreshNow} disabled={refreshing}>{refreshing ? "Reading feeds…" : "Read feeds now"}</Button>
          </>
        } />

      {error && <div role="alert" className="mb-4 border-l-2 border-sev-high bg-sev-high/10 px-3 py-2 text-sm">Couldn't load the news feed: {error}</div>}

      <div className="grid grid-cols-2 gap-3 xl:grid-cols-4">
        {statButton("fleet", <Stat label="Open on our devices" value={fleetHits} accent={fleetHits ? "text-sev-high" : undefined}
          note="Names a CVE AEGIS found in the fleet" />)}
        {statButton("touches", <Stat label="Names our products" value={fleetHits + leads} note="Fleet CVE or a product we run" />)}
        <button type="button" onClick={() => setSource(source === "cisa_kev" ? "" : "cisa_kev")} aria-pressed={source === "cisa_kev"}
          className={`h-full text-left [&>*]:h-full ${source === "cisa_kev" ? "outline outline-2 outline-accent" : ""}`}>
          <Stat label="Added to CISA KEV" value={kevAdded} accent={kevAdded ? "text-sev-critical-text" : undefined}
            note={`Exploited in the wild · last ${days} d`} />
        </button>
        <Stat label="Last 24 hours" value={lastDay} note="Items from every source" />
      </div>

      {failing.length > 0 && (
        <div role="status" className="mt-4 border-l-2 border-sev-medium bg-sev-medium/10 px-3 py-2 text-sm">
          {failing.length} source{failing.length === 1 ? "" : "s"} didn't answer on the last read: {failing.map((s) => s.name).join(", ")}.
          The rest of the feed is current. Details are in the Sources panel.
        </div>
      )}

      <div className="mt-4 grid gap-4 xl:grid-cols-4">
        <Panel className="xl:col-span-3" bodyClass=""
          title={<span className="whitespace-nowrap">{shown.length} item{shown.length === 1 ? "" : "s"}</span>}
          actions={
            <div className="flex flex-wrap items-center justify-end gap-2">
              <div role="group" aria-label="Show" className="flex">
                {VIEWS.map((v) => (
                  <button key={v.id} type="button" onClick={() => setView(v.id)} aria-pressed={view === v.id}
                    className={`-ml-px border px-2.5 py-1 text-xs first:ml-0 ${view === v.id
                      ? "relative z-10 border-accent bg-accent-fill text-white" : "border-line-strong text-ink-muted hover:text-ink"}`}>
                    {v.label}
                  </button>
                ))}
              </div>
              <select aria-label="Source" value={source} onChange={(e) => setSource(e.target.value)} className={`${searchInput} py-1 text-xs`}>
                <option value="">All sources</option>
                {KINDS.map((k) => (
                  <optgroup key={k} label={KIND_LABEL[k]}>
                    {sources.filter((s) => s.kind === k).map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
                  </optgroup>
                ))}
              </select>
              <select aria-label="Period" value={days} onChange={(e) => setDays(Number(e.target.value))} className={`${searchInput} py-1 text-xs`}>
                {DAY_OPTIONS.map((d) => <option key={d} value={d}>{d === 1 ? "Last 24 h" : `Last ${d} days`}</option>)}
              </select>
              <input aria-label="Search news" placeholder="Title, CVE or product" className={`${searchInput} w-48 py-1 text-xs`}
                value={q} onChange={(e) => setQ(e.target.value)} />
            </div>
          }>
          {data === null ? (
            <div className="p-4 text-sm text-ink-muted">{error ? "No data." : "Loading…"}</div>
          ) : shown.length === 0 ? (
            <div className="p-4">
              <EmptyState title={items.length ? "Nothing matches" : "No news stored yet"}>
                {items.length ? "Change the filter, period or search."
                  : "The hub reads every source every 30 minutes. Press Read feeds now to fetch them straight away."}
              </EmptyState>
            </div>
          ) : (
            <ul>{shown.slice(0, 400).map((i) => <NewsRow key={i.id} item={i} sources={sources} />)}</ul>
          )}
        </Panel>

        <div className="space-y-4">
          <Panel title="Sources">
            <ul className="space-y-3 text-sm">
              {KINDS.map((k) => (
                <li key={k}>
                  <div className="mb-1 text-[10px] font-semibold uppercase tracking-[0.14em] text-ink-faint">{KIND_LABEL[k]}</div>
                  <ul className="space-y-1.5">
                    {sources.filter((s) => s.kind === k).map((s) => (
                      <li key={s.id}>
                        <div className="flex items-center justify-between gap-2">
                          <a href={s.home} target="_blank" rel="noopener noreferrer" className="text-ink hover:underline">{s.name}</a>
                          {!s.enabled ? <Tag>Off</Tag> : s.last_error ? <Tag tone="warn" title={s.last_error}>Failing</Tag>
                            : <span className="tabular-nums text-xs text-ink-muted">{s.stored}</span>}
                        </div>
                        <div className="text-[11px] text-ink-faint" title={s.last_error ?? undefined}>
                          {s.enabled ? (s.last_error ? `Last good read ${ago(s.last_success)}` : `Read ${ago(s.last_success)}`) : "Turned off in hub settings"}
                        </div>
                      </li>
                    ))}
                  </ul>
                </li>
              ))}
            </ul>
          </Panel>

          <Panel title="Products we watch for">
            {data && data.watching.length === 0 ? (
              <p className="text-sm text-ink-muted">No inventory yet. Once store agents report devices, their products show here.</p>
            ) : (
              <ul className="space-y-1 text-sm">
                {(data?.watching ?? []).map((w) => (
                  <li key={w.label} className="flex justify-between gap-2">
                    <button type="button" className="text-left text-ink hover:underline" onClick={() => { setQ(w.label); setView("all"); }}>{w.label}</button>
                    <span className="tabular-nums text-xs text-ink-muted">{w.devices}</span>
                  </li>
                ))}
              </ul>
            )}
            <p className="mt-3 border-t border-line pt-3 text-xs text-ink-faint">
              Built from the inventory. A story naming one of these is a lead: news rarely says which versions are hit,
              so the nightly scan decides whether a device is actually exposed.
            </p>
          </Panel>
        </div>
      </div>
    </>
  );
}
