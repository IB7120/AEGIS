import ReactFlow, { Background, Controls, type Edge, type Node } from "reactflow";
import "reactflow/dist/style.css";
import type { SiteSummary } from "../api";
import type { Fleet } from "../fleet";
import { EmptyState, PageHeader } from "../components/ui";

function buildTopology(sites: SiteSummary[]): { nodes: Node[]; edges: Edge[] } {
  const perRow = 8;
  const base = { borderRadius: 0, fontSize: 11, color: "#d8dee6", background: "#10151c", padding: 8 };
  const nodes: Node[] = [{
    id: "hub",
    position: { x: (Math.min(sites.length, perRow) * 190) / 2 - 90, y: 0 },
    data: { label: "Head Office hub" },
    style: { ...base, background: "#151b23", border: "1px solid #4a7fb5", fontWeight: 600, width: 180 },
  }];
  const edges: Edge[] = [];
  sites.forEach((site, i) => {
    const id = `site-${site.site_id}`;
    const risky = site.open_findings > 0;
    nodes.push({
      id,
      position: { x: (i % perRow) * 190, y: 130 + Math.floor(i / perRow) * 110 },
      data: { label: `${site.site_id}\n${site.assets} assets · ${site.open_findings} findings · ${site.pending} pending` },
      style: { ...base, width: 170, whiteSpace: "pre-line", border: `1px solid ${risky ? "#dc3c3d" : "#323c49"}` },
    });
    // agents present a client certificate on port 8443
    edges.push({ id: `e-${id}`, source: "hub", target: id, label: "mTLS",
      style: { stroke: "#323c49" }, labelStyle: { fill: "#8a96a6", fontSize: 10 }, labelBgStyle: { fill: "#0b0f14" } });
  });
  return { nodes, edges };
}

export default function Topology({ fleet }: { fleet: Fleet }) {
  const { sites, loaded } = fleet;
  const topology = buildTopology(sites);
  return (
    <>
      <PageHeader title="Site topology" subtitle="Each store agent reports to the Head Office hub over mutual TLS. A red outline means the site has open findings." />
      {loaded && sites.length === 0 ? (
        <EmptyState title="No sites reporting yet">Sites appear when their agent sends its first report.</EmptyState>
      ) : (
        <div className="h-[560px] border border-line bg-panel">
          <ReactFlow key={sites.length} nodes={topology.nodes} edges={topology.edges} fitView proOptions={{ hideAttribution: true }}>
            <Background color="#232b36" gap={24} />
            <Controls showInteractive={false} />
          </ReactFlow>
        </div>
      )}
    </>
  );
}
