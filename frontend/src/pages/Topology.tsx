import ReactFlow, { Background, Controls, type Edge, type Node } from "reactflow";
import "reactflow/dist/style.css";
import { SEVERITIES, worstTierBySite, type Severity, type SiteSummary } from "../api";
import type { Fleet } from "../fleet";
import { navigate } from "../router";
import { EmptyState, PageHeader, SEV_BG, SEV_LABEL } from "../components/ui";

// Same values as the --color-sev-* theme tokens; React Flow styles nodes inline
const SEV_HEX: Record<Severity, string> = { CRITICAL: "#dc3c3d", HIGH: "#f18a59", MEDIUM: "#fbb315", LOW: "#7b8794" };

function buildTopology(sites: SiteSummary[], worst: Map<string, Severity>): { nodes: Node[]; edges: Edge[] } {
  // Past two dozen stores, full nodes turn into unreadable confetti: switch to compact tiles,
  // 12 per row, worst tier first, & drop the per-edge "mTLS" labels (the legend says it once)
  const compact = sites.length > 24;
  const perRow = compact ? 12 : 8;
  const w = compact ? 124 : 170, h = compact ? 48 : 70, gapX = compact ? 10 : 20, gapY = compact ? 12 : 40;
  const rank = (id: string) => { const t = worst.get(id); return t ? SEVERITIES.indexOf(t) : 9; };
  const ordered = compact ? [...sites].sort((a, b) => rank(a.site_id) - rank(b.site_id) || b.open_findings - a.open_findings) : sites;
  const base = { borderRadius: 0, color: "#d8dee6", background: "#10151c", cursor: "pointer" };
  const rowWidth = Math.min(ordered.length, perRow) * (w + gapX) - gapX;
  const nodes: Node[] = [{
    id: "hub",
    position: { x: rowWidth / 2 - 90, y: 0 },
    data: { label: "Head Office hub" },
    style: { ...base, cursor: "default", background: "#151b23", border: "1px solid #4a7fb5", fontWeight: 600, width: 180, fontSize: 12 },
  }];
  const edges: Edge[] = [];
  ordered.forEach((site, i) => {
    const id = `site-${site.site_id}`;
    const tier = worst.get(site.site_id);
    const colour = tier ? SEV_HEX[tier] : "#323c49";
    nodes.push({
      id,
      position: { x: (i % perRow) * (w + gapX), y: 120 + Math.floor(i / perRow) * (h + gapY) },
      data: {
        label: compact
          ? `${site.site_id.replace(/^DEMO-/, "")}\n${site.open_findings} findings · ${site.pending} pending`
          : `${site.site_id}\n${tier ? SEV_LABEL[tier] : "No open alerts"}\n${site.open_findings} findings · ${site.pending} pending`,
      },
      ariaLabel: `${site.site_id}: ${tier ? SEV_LABEL[tier] : "no open alerts"}, ${site.open_findings} findings, ${site.pending} pending`,
      style: {
        ...base, width: w, whiteSpace: "pre-line", fontSize: compact ? 10 : 11, padding: compact ? 4 : 8, lineHeight: 1.35,
        border: `1px solid ${colour}`, borderTop: `4px solid ${colour}`,
      },
    });
    // agents present a client certificate on port 8443
    edges.push({ id: `e-${id}`, source: "hub", target: id, label: compact ? undefined : "mTLS",
      style: { stroke: compact ? "#1d242e" : "#323c49" }, labelStyle: { fill: "#8a96a6", fontSize: 10 }, labelBgStyle: { fill: "#0b0f14" } });
  });
  return { nodes, edges };
}

export default function Topology({ fleet }: { fleet: Fleet }) {
  const { sites, alerts, loaded } = fleet;
  const topology = buildTopology(sites, worstTierBySite(alerts));
  return (
    <>
      <PageHeader title="Site topology" subtitle="Each store agent reports to the Head Office hub over mutual TLS. Click a site to open it." />
      {loaded && sites.length === 0 ? (
        <EmptyState title="No sites reporting yet">Sites appear when their agent sends its first report.</EmptyState>
      ) : (
        <>
          <ul className="mb-2 flex flex-wrap gap-4 text-xs text-ink-muted" aria-label="Legend: site outline colour is the worst open alert tier">
            {SEVERITIES.map((s) => (
              <li key={s} className="flex items-center gap-1.5"><span aria-hidden className={`h-2.5 w-2.5 ${SEV_BG[s]}`} />{SEV_LABEL[s]}</li>
            ))}
            <li className="flex items-center gap-1.5"><span aria-hidden className="h-2.5 w-2.5 bg-line-strong" />No open alerts</li>
            <li className="ml-auto text-ink-faint">Every link is mutual TLS on port 8443. {sites.length > 24 && "Sites sorted worst first."}</li>
          </ul>
          <div className="h-[calc(100vh-230px)] min-h-[520px] border border-line bg-panel">
            <ReactFlow key={sites.length} nodes={topology.nodes} edges={topology.edges} fitView fitViewOptions={{ maxZoom: 1 }} minZoom={0.2} proOptions={{ hideAttribution: true }}
              nodesDraggable={false} nodesConnectable={false}
              onNodeClick={(_, node) => node.id.startsWith("site-") && navigate("sites", node.id.slice(5))}>
              <Background color="#232b36" gap={24} />
              <Controls showInteractive={false} />
            </ReactFlow>
          </div>
        </>
      )}
    </>
  );
}
