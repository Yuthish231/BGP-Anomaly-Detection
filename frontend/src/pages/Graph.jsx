import { useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { forceCenter, forceCollide, forceLink, forceManyBody, forceSimulation, forceX, forceY } from "d3-force";
import { select } from "d3-selection";
import { zoom as d3zoom, zoomIdentity } from "d3-zoom";
import { TYPE_LABEL, fmt, useApi } from "../api";
import { ErrorNote, Loading, Panel, SeverityBadge, TypeTag } from "../components/ui";
import { Legend } from "../components/Viz";

// Fixed categorical order (never cycled): edge colour = incident type.
const TYPE_COLOR = {
  hijack: "var(--series-1)",
  route_leak: "var(--series-2)",
  bogon_path: "var(--series-3)",
  rpki_invalid: "var(--series-4)",
};
const edgeColor = (t) => TYPE_COLOR[t] ?? "var(--muted)";

function severityOf(score) {
  if (score >= 0.85) return "critical";
  if (score >= 0.65) return "high";
  if (score >= 0.45) return "medium";
  return "low";
}

function useWidth(ref) {
  const [w, setW] = useState(900);
  useEffect(() => {
    if (!ref.current) return undefined;
    const ro = new ResizeObserver(([e]) => setW(Math.max(320, e.contentRect.width)));
    ro.observe(ref.current);
    return () => ro.disconnect();
  }, [ref]);
  return w;
}

function layout(data, width, height) {
  const nodes = data.nodes.map((n) => ({ ...n, degree: n.offender + n.affected }));
  const links = data.links.map((l) => ({ ...l }));
  const sim = forceSimulation(nodes)
    .force("link", forceLink(links).id((d) => d.id).distance(46).strength(0.6))
    .force("charge", forceManyBody().strength(-90))
    .force("collide", forceCollide().radius((d) => radius(d) + 3))
    .force("center", forceCenter(width / 2, height / 2))
    .force("x", forceX(width / 2).strength(0.07))
    .force("y", forceY(height / 2).strength(0.1))
    .stop();
  for (let i = 0; i < 320; i++) sim.tick();

  // Initial view: fit every node (plus label room) inside the canvas.
  const pad = 40;
  const xs = nodes.map((n) => n.x), ys = nodes.map((n) => n.y);
  const [x0, x1, y0, y1] = [Math.min(...xs), Math.max(...xs), Math.min(...ys), Math.max(...ys)];
  const k = Math.min(1.6, (width - 2 * pad) / Math.max(1, x1 - x0), (height - 2 * pad) / Math.max(1, y1 - y0));
  const fit = zoomIdentity
    .translate(width / 2, height / 2)
    .scale(k)
    .translate(-(x0 + x1) / 2, -(y0 + y1) / 2);
  return { nodes, links, fit };
}

const radius = (n) => (n.offender ? 6 + 2.5 * Math.sqrt(n.offender + n.affected) : 3.5 + Math.sqrt(n.affected));

export default function Graph() {
  const [minSeverity, setMinSeverity] = useState("high");
  const [limit, setLimit] = useState(80);
  const { data, error } = useApi("/api/graph", { min_severity: minSeverity, limit });
  const wrap = useRef(null);
  const svgRef = useRef(null);
  const gRef = useRef(null);
  const zoomRef = useRef(null);
  const width = useWidth(wrap);
  const height = 620;
  const [hover, setHover] = useState(null);
  const [selected, setSelected] = useState(null);

  const graph = useMemo(() => (data ? layout(data, width, height) : null), [data, width]);

  useEffect(() => {
    if (!svgRef.current || !gRef.current) return undefined;
    const svg = select(svgRef.current);
    const z = d3zoom().scaleExtent([0.3, 6]).on("zoom", (e) => {
      select(gRef.current).attr("transform", e.transform);
    });
    svg.call(z).call(z.transform, graph?.fit ?? zoomIdentity);
    zoomRef.current = { svg, z };
    return () => svg.on(".zoom", null);
  }, [graph]);

  const resetView = () => {
    if (zoomRef.current && graph) zoomRef.current.svg.call(zoomRef.current.z.transform, graph.fit);
  };

  const neighbours = useMemo(() => {
    const focus = hover ?? selected?.id;
    if (!graph || !focus) return null;
    const set = new Set([focus]);
    graph.links.forEach((l) => {
      if (l.source.id === focus) set.add(l.target.id);
      if (l.target.id === focus) set.add(l.source.id);
    });
    return set;
  }, [graph, hover, selected]);

  const selLinks = useMemo(() => (selected && graph
    ? graph.links.filter((l) => l.source.id === selected.id || l.target.id === selected.id) : []),
  [selected, graph]);

  const types = useMemo(() => [...new Set((data?.links || []).map((l) => l.type))], [data]);

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-[22px] font-semibold m-0">AS relationship graph</h1>
          <p className="text-[13px] text-ink-2 m-0 mt-1 max-w-[760px]">
            Each coloured node is an AS that caused an incident or lost its routes in an outage; grey nodes are the ASes whose prefixes it
            affected (previous origins for a hijack, route origins for a leak). Scroll to zoom, drag to pan,
            click a node for details.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {[["critical", "Critical"], ["high", "High +"], ["medium", "Medium +"]].map(([v, l]) => (
            <button key={v} className="chip" aria-pressed={minSeverity === v}
                    onClick={() => { setMinSeverity(v); setSelected(null); }}>{l}</button>
          ))}
          <select aria-label="Incidents shown" value={limit} onChange={(e) => { setLimit(Number(e.target.value)); setSelected(null); }}>
            {[40, 80, 160, 300].map((n) => <option key={n} value={n}>Top {n} incidents</option>)}
          </select>
        </div>
      </div>

      <ErrorNote error={error} />
      <div className="grid xl:grid-cols-[1fr_320px] gap-4">
        <section className="card min-w-0 overflow-hidden relative" ref={wrap}>
          {!graph ? <Loading what="Laying out graph" /> : (
            <>
              <svg ref={svgRef} width="100%" height={height} role="img"
                   aria-label={`Graph of ${graph.nodes.length} ASes and ${graph.links.length} relationships`}
                   style={{ display: "block", cursor: "grab", background: "var(--surface)" }}>
                <g ref={gRef}>
                  {graph.links.map((l, i) => {
                    const dim = neighbours && !(neighbours.has(l.source.id) && neighbours.has(l.target.id));
                    return (
                      <line key={i} x1={l.source.x} y1={l.source.y} x2={l.target.x} y2={l.target.y}
                            stroke={edgeColor(l.type)} strokeWidth={1.2 + Math.min(3, l.count)}
                            strokeOpacity={dim ? 0.08 : 0.7} />
                    );
                  })}
                  {graph.nodes.map((n) => {
                    const dim = neighbours && !neighbours.has(n.id);
                    const fill = n.offender ? `var(--sev-${severityOf(n.max_score)})` : "var(--muted)";
                    return (
                      <g key={n.id} className="graph-node" transform={`translate(${n.x},${n.y})`}
                         opacity={dim ? 0.2 : 1}
                         onMouseEnter={() => setHover(n.id)} onMouseLeave={() => setHover(null)}
                         onClick={() => setSelected(n)}>
                        <circle r={radius(n)} fill={fill} stroke="var(--surface)" strokeWidth={2} />
                        {(n.offender > 0 || hover === n.id || selected?.id === n.id) && (
                          <text y={-radius(n) - 4} textAnchor="middle" fontSize={10}
                                fill="var(--ink)" stroke="var(--surface)" strokeWidth={3} paintOrder="stroke"
                                style={{ pointerEvents: "none" }}>
                            AS{n.id}
                          </text>
                        )}
                      </g>
                    );
                  })}
                </g>
              </svg>
              <div className="absolute left-3 bottom-3 card px-3 py-2 flex flex-col gap-1.5">
                <Legend items={types.map((t) => [TYPE_LABEL[t] ?? t, edgeColor(t)])} />
                <Legend shape="dot" items={[["Main AS (critical)", "var(--sev-critical)"],
                                            ["Main AS (high)", "var(--sev-high)"],
                                            ["Affected AS", "var(--muted)"]]} />
              </div>
              <div className="absolute right-3 top-3 flex items-center gap-3 text-[11px] text-muted">
                {fmt.int(graph.nodes.length)} ASes · {fmt.int(graph.links.length)} links · {data.incidents} incidents
                <button className="chip" onClick={resetView}>Fit view</button>
              </div>
            </>
          )}
        </section>

        <Panel title={selected ? `AS${selected.id}` : "Details"}
               subtitle={selected ? `main AS in ${selected.offender} incident(s) · otherwise affected in ${selected.affected}` : "Click a node in the graph"}>
          {selected ? (
            <div className="flex flex-col gap-3">
              {selected.offender > 0 && (
                <div className="flex items-center gap-2 text-[13px]">
                  Worst incident <SeverityBadge severity={severityOf(selected.max_score)} />
                  <span className="tnum text-muted">score {fmt.score(selected.max_score)}</span>
                </div>
              )}
              <Link to={`/lookup?q=AS${selected.id}`} className="btn no-underline text-center">Open AS lookup</Link>
              <div className="text-[12px] text-muted">Relationships</div>
              <div className="flex flex-col gap-1.5 max-h-[380px] overflow-y-auto">
                {selLinks.map((l, i) => {
                  const other = l.source.id === selected.id ? l.target.id : l.source.id;
                  const role = l.source.id === selected.id ? "affected" : "offender";
                  return (
                    <Link key={i} to={`/incidents/${l.incident_id}`}
                          className="flex items-center gap-2 text-[13px] no-underline text-ink hover:bg-surface-2 rounded px-1 py-0.5">
                      <span className="inline-block h-2 w-3 rounded" style={{ background: edgeColor(l.type) }} />
                      <TypeTag type={l.type} />
                      <span className="font-mono">AS{other}</span>
                      <span className="text-muted text-[11px] ml-auto">{role}</span>
                    </Link>
                  );
                })}
              </div>
            </div>
          ) : (
            <p className="text-[13px] text-ink-2 m-0">
              Larger nodes are involved in more incidents. Hover to highlight an AS and its neighbours.
            </p>
          )}
        </Panel>
      </div>
    </div>
  );
}
