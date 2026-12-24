import { useMemo, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { TYPE_LABEL, fmt, useApi } from "../api";
import { ErrorNote, Loading, Panel, SeverityBadge, TypeTag } from "../components/ui";
import {
  ActivityTimeline, AlertHeatmap, HourlyIncidents, KpiTile, SeverityMixBar, Sparkline,
  TopAsnBars, TypeSeverityBars, SEV_COLOR,
} from "../components/Viz";

function IncidentFeed({ items }) {
  const navigate = useNavigate();
  if (!items?.length) return <div className="text-muted text-sm py-4">No incidents at this severity.</div>;
  return (
    <div className="flex flex-col gap-2">
      {items.map((i) => (
        <button key={i.id} onClick={() => navigate(`/incidents/${i.id}`)}
                className="sev-stripe card text-left px-3 py-2.5 cursor-pointer hover:bg-surface-2"
                style={{ "--stripe": SEV_COLOR(i.severity), borderRadius: 10 }}>
          <div className="flex flex-wrap items-center gap-2 mb-1">
            <SeverityBadge severity={i.severity} />
            <TypeTag type={i.incident_type} />
            <span className="text-[12px] text-muted ml-auto whitespace-nowrap">{fmt.time(i.start_time)}</span>
          </div>
          <div className="text-[13px] leading-snug text-ink">{i.summary}</div>
          <div className="text-[11px] text-muted mt-1">
            {fmt.int(i.n_prefixes)} prefix{i.n_prefixes === 1 ? "" : "es"} · {fmt.int(i.n_alerts)} alerts
            {i.max_peers ? ` · up to ${i.max_peers} peers` : ""} · score {fmt.score(i.severity_score)}
          </div>
        </button>
      ))}
    </div>
  );
}

export default function Overview() {
  const stats = useApi("/api/statistics");
  const activity = useApi("/api/activity");
  const alertTl = useApi("/api/activity/alerts");
  const hourly = useApi("/api/incidents-timeline");
  const top = useApi("/api/incidents", { limit: 6, min_severity: "high" });
  const asns = useApi("/api/top/asns", { limit: 8, min_severity: "medium" });
  const models = useApi("/api/models");
  const [includeLow, setIncludeLow] = useState(false);

  const threshold = useMemo(() => {
    const m = (models.data || []).find((x) => x.name === "isolation_forest");
    return m?.severity_thresholds?.anomalous ?? null;
  }, [models.data]);
  const series = useMemo(() => {
    const a = activity.data || [];
    return { updates: a.map((d) => d.total_updates), withdrawals: a.map((d) => d.withdrawals) };
  }, [activity.data]);

  if (stats.error) return <ErrorNote error={stats.error} />;
  if (!stats.data) return <Loading />;
  const s = stats.data;
  const sev = s.incidents_by_severity || {};
  const types = s.incidents_by_type || {};
  const flagged = (activity.data || []).filter((d) => d.classification && d.classification !== "normal").length;

  return (
    <div className="flex flex-col gap-4">
      <section className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-[22px] font-semibold m-0">Routing anomaly overview</h1>
          <p className="text-[13px] text-ink-2 m-0 mt-1">
            {s.latest_run
              ? <>Collector <strong>{s.latest_run.collector}</strong> · {s.latest_run.window} windows · {fmt.time(s.time_range.start)} – {fmt.time(s.time_range.end)}</>
              : "No pipeline run published yet"}
          </p>
        </div>
        <Link to="/incidents?min_severity=high" className="btn btn-primary no-underline">
          Review {fmt.int((sev.critical || 0) + (sev.high || 0))} critical & high incidents
        </Link>
      </section>

      <div className="grid grid-cols-2 lg:grid-cols-5 gap-3">
        <KpiTile label="BGP updates analysed" value={fmt.compact(s.updates_processed)} sub={`${fmt.int(s.windows)} one-minute windows`}>
          <Sparkline values={series.updates} />
        </KpiTile>
        <KpiTile label="Incidents" value={fmt.int(s.incidents)} sub={`${fmt.int(s.open_incidents)} open for triage`}>
          <SeverityMixBar counts={sev} />
        </KpiTile>
        <KpiTile label="Critical + high" value={fmt.int((sev.critical || 0) + (sev.high || 0))}
                 sub={`${fmt.int(sev.critical || 0)} critical · ${fmt.int(sev.high || 0)} high`} tone="var(--sev-critical)">
          <SeverityMixBar counts={{ critical: sev.critical, high: sev.high }} />
        </KpiTile>
        <KpiTile label="Hijacks · leaks" value={`${fmt.int(types.hijack || 0)} · ${fmt.int(types.route_leak || 0)}`}
                 sub={`${fmt.int(types.rpki_invalid || 0)} RPKI-invalid · ${fmt.int(types.bogon_path || 0)} private ASN`} />
        <KpiTile label="Unusual windows" value={fmt.int(flagged)}
                 sub={`of ${fmt.int(s.windows)} flagged by the model`}>
          <Sparkline values={series.withdrawals} color="var(--series-2)" />
        </KpiTile>
      </div>

      <div className="grid xl:grid-cols-[1.6fr_1fr] gap-4">
        <Panel title="Routing activity and anomaly level" subtitle="Updates per minute with the collector-wide model score">
          {activity.data ? <ActivityTimeline data={activity.data} threshold={threshold} /> : <Loading />}
        </Panel>
        <Panel title="Highest-severity incidents"
               actions={<Link to="/incidents?min_severity=high" className="text-[13px] text-accent no-underline">View all</Link>}>
          {top.data ? <IncidentFeed items={top.data.items} /> : <Loading />}
        </Panel>
      </div>

      <Panel title="Alert heatmap" subtitle="Each cell is one minute of the day; colour shows the severity-weighted alert load">
        {alertTl.data ? <AlertHeatmap timeline={alertTl.data} /> : <Loading />}
      </Panel>

      <div className="grid lg:grid-cols-3 gap-4">
        <Panel title="Incidents per hour"
               actions={
                 <button className="chip" aria-pressed={includeLow} onClick={() => setIncludeLow(!includeLow)}>
                   Include low
                 </button>
               }>
          {hourly.data ? <HourlyIncidents data={hourly.data} includeLow={includeLow} /> : <Loading />}
        </Panel>
        <Panel title="Incident types" subtitle="Click a type to list its incidents">
          <TypeSeverityBars rows={s.incidents_by_type_severity} />
        </Panel>
        <Panel title="ASes with most incidents" subtitle="Medium severity and above"
               actions={<Link to="/graph" className="text-[13px] text-accent no-underline">AS graph</Link>}>
          {asns.data ? <TopAsnBars rows={asns.data} /> : <Loading />}
        </Panel>
      </div>

      <p className="text-[12px] text-muted m-0">
        {Object.entries(types).length} incident types · {TYPE_LABEL.ml_anomaly} incidents are statistical
        outliers without protocol evidence and are low severity by design.
      </p>
    </div>
  );
}
