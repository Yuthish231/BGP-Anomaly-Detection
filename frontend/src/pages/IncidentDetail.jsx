import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { HOSTED, STATUSES, STATUS_LABEL, api, fmt, useApi } from "../api";
import AsPath from "../components/AsPath";
import { ComponentBars, HourlyIncidents, SEV_COLOR } from "../components/Viz";
import {
  AsnLink, ErrorNote, Loading, Panel, PrefixLink, SeverityBadge, StatusTag, TypeTag,
} from "../components/ui";

function Triage({ incident, onSaved }) {
  const [status, setStatus] = useState(incident.status);
  const [note, setNote] = useState(incident.analyst_note || "");
  const [saving, setSaving] = useState(false);
  const [msg, setMsg] = useState(null);
  useEffect(() => {
    setStatus(incident.status);
    setNote(incident.analyst_note || "");
  }, [incident.id, incident.status, incident.analyst_note]);

  const dirty = status !== incident.status || note !== (incident.analyst_note || "");
  const save = async () => {
    setSaving(true);
    setMsg(null);
    try {
      const updated = await api.patch(`/api/incidents/${incident.id}`, { status, analyst_note: note });
      onSaved(updated);
      setMsg("Saved");
    } catch (e) {
      setMsg(`Save failed: ${e.message}`);
    } finally {
      setSaving(false);
    }
  };

  return (
    <Panel title="Analyst triage" subtitle="Confirmed and false-positive verdicts are exported as labels for supervised training">
      <div className="flex flex-col gap-2">
        <label className="text-[13px] text-ink-2" htmlFor="status">Status</label>
        <select id="status" value={status} onChange={(e) => setStatus(e.target.value)}>
          {STATUSES.map((s) => <option key={s} value={s}>{STATUS_LABEL[s]}</option>)}
        </select>
        <label className="text-[13px] text-ink-2 mt-1" htmlFor="note">Note</label>
        <textarea id="note" rows={3} value={note} maxLength={4000} onChange={(e) => setNote(e.target.value)}
                  placeholder="e.g. verified with RIPEstat BGPlay; origin change was a planned migration" />
        <div className="flex items-center gap-3">
          <button className="btn btn-primary" disabled={!dirty || saving} onClick={save}>
            {saving ? "Saving..." : "Save"}
          </button>
          {msg && <span className="text-[13px] text-ink-2" role="status">{msg}</span>}
        </div>
      </div>
    </Panel>
  );
}

function Field({ label, children }) {
  return (
    <div>
      <div className="text-[12px] text-muted">{label}</div>
      <div className="text-[14px] mt-0.5">{children}</div>
    </div>
  );
}

export default function IncidentDetail() {
  const { id } = useParams();
  const { data, error } = useApi(`/api/incidents/${id}`);
  const [inc, setInc] = useState(null);
  const [showAll, setShowAll] = useState(false);
  useEffect(() => setInc(data), [data]);

  if (error) return <ErrorNote error={error} />;
  if (!inc) return <Loading />;

  const alerts = showAll ? inc.alerts : inc.alerts.slice(0, 25);
  const top = [...inc.alerts].sort((a, b) => b.severity_score - a.severity_score)[0];
  const perWindow = Object.values(inc.alerts.reduce((acc, a) => {
    const k = a.window_start;
    acc[k] = acc[k] || { hour: k };
    acc[k][a.severity] = (acc[k][a.severity] || 0) + 1;
    return acc;
  }, {})).sort((a, b) => a.hour.localeCompare(b.hour));

  return (
    <div className="flex flex-col gap-4">
      <Link to="/incidents" className="text-[13px] text-accent no-underline">&larr; Incidents</Link>
      <section className="card sev-stripe px-5 py-4" style={{ "--stripe": SEV_COLOR(inc.severity) }}>
        <div className="flex flex-wrap items-center gap-3">
          <SeverityBadge severity={inc.severity} />
          <TypeTag type={inc.incident_type} />
          <StatusTag status={inc.status} />
          {inc.source === "stream" && <span className="text-[12px] text-muted">real-time</span>}
        </div>
        <h1 className="text-[20px] font-semibold mt-2 mb-3 leading-snug">{inc.summary}</h1>
        <div className="flex flex-wrap gap-x-8 gap-y-2">
          {[["Severity score", fmt.score(inc.severity_score)], ["Prefixes", fmt.int(inc.n_prefixes)],
            ["Alerts", fmt.int(inc.n_alerts)], ["Peers observing", fmt.int(inc.max_peers)],
            ["Duration", `${Math.max(1, Math.round((new Date(inc.end_time) - new Date(inc.start_time)) / 60000))} min`]]
            .map(([l, v]) => (
              <div key={l}>
                <div className="text-[12px] text-muted">{l}</div>
                <div className="text-[22px] font-semibold tnum leading-tight">{v}</div>
              </div>
            ))}
        </div>
      </section>

      <div className="grid lg:grid-cols-[2fr_1fr] gap-4">
        <div className="flex flex-col gap-4">
          <Panel title="Details">
            <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
              <Field label={inc.incident_type === "outage" ? "Affected AS" : "Offending AS"}><AsnLink asn={inc.offending_asn} /></Field>
              <Field label="Start">{fmt.time(inc.start_time)}</Field>
              <Field label="End">{fmt.time(inc.end_time)}</Field>
              <Field label="Peak window">{fmt.time(inc.peak_window)}</Field>
            </div>
          </Panel>

          {perWindow.length > 0 && (
            <Panel title="Alert timeline" subtitle="Prefix alerts per window during this incident">
              <HourlyIncidents data={perWindow} includeLow />
            </Panel>
          )}

          <Panel title="Evidence" subtitle="Why this was raised">
            <ul className="m-0 pl-5 text-[14px] flex flex-col gap-1">
              {(inc.reasons || []).map((r, i) => <li key={i}>{r}</li>)}
            </ul>
            {top?.components && (
              <div className="mt-4">
                <div className="text-[12px] text-muted mb-1.5">
                  Score components of the strongest alert (combined by noisy-OR)
                </div>
                <ComponentBars components={top.components} />
              </div>
            )}
            {top?.explanation && (
              <p className="text-[13px] text-ink-2 mt-3 mb-0">
                <span className="text-muted">Model attribution (SHAP): </span>{top.explanation}
              </p>
            )}
          </Panel>

          {(inc.example_path || inc.path_annotation) && (
            <Panel title="Example AS path">
              <AsPath path={inc.example_path} annotation={inc.path_annotation} offending={inc.offending_asn}
                      role={inc.incident_type === "outage" ? "affected" : "offending"} />
            </Panel>
          )}
        </div>

        <div className="flex flex-col gap-4">
          {!HOSTED && <Triage incident={inc} onSaved={(u) => setInc({ ...inc, ...u })} />}
          <Panel title={`Prefixes (${fmt.int(inc.n_prefixes)})`}>
            <div className="flex flex-col gap-1 max-h-[260px] overflow-y-auto">
              {(inc.prefixes || []).map((p) => <PrefixLink key={p} prefix={p} />)}
              {!inc.prefixes?.length && <span className="text-muted text-[13px]">Collector-wide</span>}
            </div>
          </Panel>
          {inc.asns?.length > 0 && (
            <Panel title="ASes involved">
              <div className="flex flex-wrap gap-x-3 gap-y-1">
                {inc.asns.map((a) => <AsnLink key={a} asn={a} />)}
              </div>
            </Panel>
          )}
        </div>
      </div>

      <Panel title={`Alerts (${fmt.int(inc.alerts.length)})`} subtitle="One row per prefix and window">
        <div className="overflow-x-auto">
          <table className="data">
            <thead>
              <tr><th>Window</th><th>Prefix</th><th>Severity</th><th className="tnum">Score</th>
                <th className="tnum">ML pct.</th><th>Origins</th><th className="tnum">Peers</th><th>Reasons</th></tr>
            </thead>
            <tbody>
              {alerts.map((a) => (
                <tr key={a.id}>
                  <td className="text-[13px] whitespace-nowrap">{fmt.time(a.window_start)}</td>
                  <td><PrefixLink prefix={a.prefix} /></td>
                  <td><SeverityBadge severity={a.severity} /></td>
                  <td className="tnum">{fmt.score(a.severity_score)}</td>
                  <td className="tnum">{a.ml_percentile == null ? "-" : (100 * a.ml_percentile).toFixed(1)}</td>
                  <td className="font-mono text-[12px]">{(a.origins || []).map((o) => `AS${o}`).join(", ") || "-"}</td>
                  <td className="tnum">{a.n_peers}</td>
                  <td className="text-[12px] text-ink-2 max-w-[380px]">{(a.reasons || []).join("; ")}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {inc.alerts.length > 25 && (
          <button className="btn mt-3" onClick={() => setShowAll(!showAll)}>
            {showAll ? "Show fewer" : `Show all ${inc.alerts.length}`}
          </button>
        )}
      </Panel>
    </div>
  );
}
