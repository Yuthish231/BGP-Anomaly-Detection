import { Link } from "react-router-dom";

// Edge label for the link between hop i and hop i+1 (towards the origin),
// i.e. how hop i received the route.
const EDGE = {
  up: { label: "from customer" },
  down: { label: "from provider" },
  flat: { label: "from peer" },
};

/**
 * AS path drawn observer-first (collector peer on the left, origin on the
 * right), with the inferred business relationship on each link and the
 * main AS of the incident highlighted: the one that caused it, or for an
 * outage the one that lost its routes (``role``).
 */
export default function AsPath({ path, annotation, offending, role = "offending" }) {
  const hops = annotation?.length
    ? annotation.map(([asn, edge]) => ({ asn: String(asn), edge }))
    : (path || "").split(/\s+/).filter(Boolean).map((asn) => ({ asn, edge: null }));
  if (!hops.length) return <div className="text-muted text-sm">No example path recorded.</div>;

  return (
    <div>
      <div className="flex flex-wrap items-center gap-y-3" role="list" aria-label="AS path, collector peer first">
        {hops.map((h, i) => {
          const isOffender = offending && h.asn === String(offending);
          const isOrigin = i === hops.length - 1;
          const isPeer = i === 0;
          const edge = EDGE[h.edge];
          return (
            <div key={i} className="flex items-center" role="listitem">
              <Link
                to={`/lookup?q=AS${h.asn}`}
                className="no-underline rounded-md px-2.5 py-1.5 text-center"
                style={{
                  border: `1px solid ${isOffender ? "var(--sev-critical)" : "var(--border)"}`,
                  background: isOffender ? "color-mix(in srgb, var(--sev-critical) 12%, var(--surface))" : "var(--surface-2)",
                  color: "var(--ink)",
                }}
                aria-label={`AS${h.asn}${isOffender ? `, ${role} AS` : isOrigin ? ", origin" : isPeer ? ", collector peer" : ""}`}
              >
                <div className="font-mono text-[13px] font-semibold">AS{h.asn}</div>
                <div className="text-[10px] text-muted">
                  {isOffender ? role : isOrigin ? "origin" : isPeer ? "collector peer" : " "}
                </div>
              </Link>
              {i < hops.length - 1 && (
                <div className="flex flex-col items-center px-1.5 min-w-[70px]">
                  <span className="text-[10px] text-muted whitespace-nowrap">{edge ? edge.label : "unknown"}</span>
                  <span className="text-ink-2 leading-none" aria-hidden>
                    {"←──"}
                  </span>
                </div>
              )}
            </div>
          );
        })}
      </div>
      <p className="text-[12px] text-muted mt-3 mb-0">
        Announcements travel right to left. Relationships are CAIDA inferences; the link into the
        collector peer is not judged by the valley-free check.
      </p>
    </div>
  );
}
