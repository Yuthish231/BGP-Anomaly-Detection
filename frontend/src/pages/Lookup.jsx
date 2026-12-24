import { useNavigate, useSearchParams } from "react-router-dom";
import { fmt, useApi } from "../api";
import {
  AsnLink, Empty, ErrorNote, Loading, Panel, PrefixLink, SeverityBadge, StatusTag, TypeTag,
} from "../components/ui";

function classify(q) {
  const s = q.trim();
  if (!s) return null;
  const asn = s.toUpperCase().replace(/^AS/, "");
  if (/^\d+$/.test(asn)) return { kind: "as", path: `/api/as/${asn}`, label: `AS${asn}` };
  if (s.includes("/")) return { kind: "prefix", path: `/api/prefixes/${s}`, label: s };
  return { kind: "invalid" };
}

function IncidentTable({ items }) {
  const navigate = useNavigate();
  if (!items?.length) return <Empty>None.</Empty>;
  return (
    <div className="overflow-x-auto">
      <table className="data">
        <thead><tr><th>Severity</th><th>Type</th><th>Summary</th><th>Start</th><th>Status</th></tr></thead>
        <tbody>
          {items.map((i) => (
            <tr key={i.id} className="clickable" onClick={() => navigate(`/incidents/${i.id}`)}>
              <td><SeverityBadge severity={i.severity} /></td>
              <td><TypeTag type={i.incident_type} /></td>
              <td className="text-[13px]">{i.summary}</td>
              <td className="text-[13px] whitespace-nowrap">{fmt.time(i.start_time)}</td>
              <td><StatusTag status={i.status} /></td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export default function Lookup() {
  const [params, setParams] = useSearchParams();
  const q = params.get("q") || "";
  const target = classify(q);
  const { data, error, loading } = useApi(target?.path && target.kind !== "invalid" ? target.path : null);

  return (
    <div className="flex flex-col gap-4">
      <h1 className="text-[20px] font-semibold m-0">Prefix / AS lookup</h1>
      <form
        className="flex gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          const v = new FormData(e.currentTarget).get("q").toString().trim();
          setParams(v ? { q: v } : {});
        }}
      >
        <input name="q" key={q} defaultValue={q} placeholder="e.g. 192.0.2.0/24 or AS64515" className="w-80"
               aria-label="Prefix or ASN" />
        <button className="btn btn-primary" type="submit">Look up</button>
      </form>

      {!target && <Empty>Enter a prefix (with mask) or an AS number.</Empty>}
      {target?.kind === "invalid" && <Empty>Not a prefix or ASN. Prefixes need a mask, e.g. 10.0.0.0/8.</Empty>}
      {target && target.kind !== "invalid" && loading && <Loading />}
      {error && (error.status === 404 ? <Empty>No alerts or incidents recorded for {target.label}.</Empty> : <ErrorNote error={error} />)}

      {data && target.kind === "prefix" && (
        <>
          <Panel title={data.prefix} subtitle={`Origins seen in alerts: ${data.origins_seen.map((o) => "AS" + o).join(", ") || "none"}`}>
            <IncidentTable items={data.incidents} />
          </Panel>
          <Panel title={`Alerts (${data.alerts.length})`}>
            <div className="overflow-x-auto">
              <table className="data">
                <thead><tr><th>Window</th><th>Type</th><th>Severity</th><th>Main AS</th><th>Reasons</th></tr></thead>
                <tbody>
                  {data.alerts.map((a) => (
                    <tr key={a.id}>
                      <td className="text-[13px] whitespace-nowrap">{fmt.time(a.window_start)}</td>
                      <td><TypeTag type={a.alert_type} /></td>
                      <td><SeverityBadge severity={a.severity} /></td>
                      <td><AsnLink asn={a.offending_asn} /></td>
                      <td className="text-[12px] text-ink-2">{(a.reasons || []).join("; ")}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Panel>
        </>
      )}

      {data && target.kind === "as" && (
        <>
          <Panel title={`AS${data.asn} as the main AS`} subtitle="Incidents where this AS originated, leaked, appeared as a reserved ASN or lost its own routes">
            <IncidentTable items={data.as_offender} />
          </Panel>
          <Panel title="Other incidents involving this AS" subtitle="e.g. as the previous (victim) origin">
            <IncidentTable items={data.involved} />
          </Panel>
          {data.prefixes.length > 0 && (
            <Panel title={`Prefixes in alerts (${data.prefixes.length})`}>
              <div className="flex flex-wrap gap-x-4 gap-y-1">
                {data.prefixes.map((p) => <PrefixLink key={p} prefix={p} />)}
              </div>
            </Panel>
          )}
        </>
      )}
    </div>
  );
}
