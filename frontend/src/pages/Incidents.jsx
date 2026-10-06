import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { SEVERITIES, STATUSES, STATUS_LABEL, TYPE_LABEL, fmt, useApi } from "../api";
import { AsnLink, Empty, ErrorNote, Loading, SeverityBadge, StatusTag, TypeTag } from "../components/ui";

const PAGE = 50;

export default function Incidents() {
  const [params, setParams] = useSearchParams();
  const navigate = useNavigate();
  const f = {
    type: params.get("type") || "",
    min_severity: params.get("min_severity") || "",
    status: params.get("status") || "",
    q: params.get("q") || "",
    sort: params.get("sort") || "severity",
    offset: Number(params.get("offset") || 0),
  };
  const { data, error, loading } = useApi("/api/incidents", { ...f, limit: PAGE });

  const set = (k, v) => {
    const next = new URLSearchParams(params);
    if (v === "" || v == null) next.delete(k);
    else next.set(k, v);
    if (k !== "offset") next.delete("offset");
    setParams(next, { replace: true });
  };

  return (
    <div className="flex flex-col gap-4">
      <h1 className="text-[20px] font-semibold m-0">Incidents</h1>

      <div className="flex flex-wrap gap-2 items-center">
        <input type="search" placeholder="Search summary or prefix" defaultValue={f.q} aria-label="Search"
               onKeyDown={(e) => e.key === "Enter" && set("q", e.currentTarget.value.trim())}
               className="w-64" />
        <select aria-label="Type" value={f.type} onChange={(e) => set("type", e.target.value)}>
          <option value="">All types</option>
          {Object.entries(TYPE_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
        </select>
        <select aria-label="Minimum severity" value={f.min_severity} onChange={(e) => set("min_severity", e.target.value)}>
          <option value="">Any severity</option>
          {SEVERITIES.map((s) => <option key={s} value={s}>{s[0].toUpperCase() + s.slice(1)} and above</option>)}
        </select>
        <select aria-label="Status" value={f.status} onChange={(e) => set("status", e.target.value)}>
          <option value="">Any status</option>
          {STATUSES.map((s) => <option key={s} value={s}>{STATUS_LABEL[s]}</option>)}
        </select>
        <select aria-label="Sort" value={f.sort} onChange={(e) => set("sort", e.target.value)}>
          <option value="severity">Sort: severity</option>
          <option value="time">Sort: newest</option>
        </select>
        {data && <span className="text-[13px] text-muted ml-auto">{fmt.int(data.total)} incidents</span>}
      </div>

      <ErrorNote error={error} />
      <div className="card overflow-x-auto">
        {loading && !data ? <Loading /> : data && data.items.length === 0 ? (
          <Empty>No incidents match these filters.</Empty>
        ) : data && (
          <table className="data">
            <thead>
              <tr>
                <th>Severity</th><th className="tnum">Score</th><th>Type</th><th>Summary</th>
                <th>Offending AS</th><th className="tnum">Prefixes</th><th className="tnum">Peers</th>
                <th>Start</th><th>Status</th>
              </tr>
            </thead>
            <tbody>
              {data.items.map((i) => (
                <tr key={i.id} className="clickable" onClick={() => navigate(`/incidents/${i.id}`)}>
                  <td><SeverityBadge severity={i.severity} /></td>
                  <td className="tnum">{fmt.score(i.severity_score)}</td>
                  <td><TypeTag type={i.incident_type} /></td>
                  <td className="text-[13px] max-w-[420px]">
                    <Link to={`/incidents/${i.id}`} className="text-ink no-underline">{i.summary}</Link>
                    {i.source === "stream" && <span className="ml-2 text-[11px] text-muted">stream</span>}
                  </td>
                  <td onClick={(e) => e.stopPropagation()}><AsnLink asn={i.offending_asn} /></td>
                  <td className="tnum">{fmt.int(i.n_prefixes)}</td>
                  <td className="tnum">{fmt.int(i.max_peers)}</td>
                  <td className="text-[13px] text-ink-2 whitespace-nowrap">{fmt.time(i.start_time)}</td>
                  <td><StatusTag status={i.status} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {data && data.total > PAGE && (
        <div className="flex gap-2 items-center justify-end text-[13px]">
          <button className="btn" disabled={f.offset === 0} onClick={() => set("offset", Math.max(0, f.offset - PAGE))}>Previous</button>
          <span className="text-muted">{f.offset + 1}-{Math.min(f.offset + PAGE, data.total)} of {fmt.int(data.total)}</span>
          <button className="btn" disabled={f.offset + PAGE >= data.total} onClick={() => set("offset", f.offset + PAGE)}>Next</button>
        </div>
      )}
    </div>
  );
}
