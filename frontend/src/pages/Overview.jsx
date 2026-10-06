import { Link, useNavigate } from "react-router-dom";
import { fmt, useApi } from "../api";
import { ActivityChart, AlertTimeline, TypeBars } from "../components/Charts";
import { ErrorNote, Loading, Panel, SeverityBadge, StatTile, TypeTag } from "../components/ui";

export default function Overview() {
  const stats = useApi("/api/statistics");
  const activity = useApi("/api/activity");
  const timeline = useApi("/api/activity/alerts");
  const top = useApi("/api/incidents", { limit: 8, min_severity: "medium" });
  const navigate = useNavigate();

  if (stats.error) return <ErrorNote error={stats.error} />;
  if (!stats.data) return <Loading />;
  const s = stats.data;
  const sev = s.incidents_by_severity || {};
  const urgent = (sev.critical || 0) + (sev.high || 0);

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h1 className="text-[20px] font-semibold m-0">Overview</h1>
        <span className="text-[13px] text-muted">
          {s.latest_run
            ? `Collector ${s.latest_run.collector ?? "-"} · ${s.latest_run.window ?? ""} windows · ${fmt.time(s.time_range.start)} to ${fmt.time(s.time_range.end)}`
            : "No pipeline run published yet"}
        </span>
      </div>

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <StatTile label="BGP updates processed" value={fmt.compact(s.updates_processed)} sub={`${fmt.int(s.windows)} windows`} />
        <StatTile label="Incidents" value={fmt.int(s.incidents)} sub={`${fmt.int(s.open_incidents)} open`} />
        <StatTile label="Critical or high" value={fmt.int(urgent)} sub={`${fmt.int(sev.medium || 0)} medium, ${fmt.int(sev.low || 0)} low`} />
        <StatTile label="Alerts (prefix-windows)" value={fmt.compact(s.alerts)} sub="grouped into incidents" />
      </div>

      <div className="grid lg:grid-cols-2 gap-4">
        <Panel title="Routing activity" subtitle="Updates per window seen by the collector">
          {activity.data ? <ActivityChart data={activity.data} /> : <Loading />}
        </Panel>
        <Panel title="Alerts over time" subtitle="Alerts per window, by severity">
          {timeline.data ? <AlertTimeline data={timeline.data} /> : <Loading />}
        </Panel>
      </div>

      <div className="grid lg:grid-cols-[1fr_2fr] gap-4">
        <Panel title="Incidents by type">
          <TypeBars counts={s.incidents_by_type} />
        </Panel>
        <Panel
          title="Highest-severity incidents"
          actions={<Link to="/incidents" className="text-[13px] text-accent no-underline">View all</Link>}
        >
          {top.data ? (
            <div className="overflow-x-auto">
            <table className="data">
              <thead>
                <tr><th>Severity</th><th>Type</th><th>Summary</th><th>Start</th></tr>
              </thead>
              <tbody>
                {top.data.items.map((i) => (
                  <tr key={i.id} className="clickable" onClick={() => navigate(`/incidents/${i.id}`)}>
                    <td><SeverityBadge severity={i.severity} /></td>
                    <td><TypeTag type={i.incident_type} /></td>
                    <td className="text-[13px]">
                      <Link to={`/incidents/${i.id}`} className="text-ink no-underline">{i.summary}</Link>
                    </td>
                    <td className="text-[13px] text-ink-2 whitespace-nowrap">{fmt.time(i.start_time)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            </div>
          ) : (
            <Loading />
          )}
        </Panel>
      </div>
    </div>
  );
}
