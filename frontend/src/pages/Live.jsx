import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { HOSTED, api, fmt, useApi } from "../api";
import { ErrorNote, Panel, SeverityBadge, StatTile, TypeTag } from "../components/ui";
import { ProgressMeter } from "../components/Viz";

export default function Live() {
  const [status, setStatus] = useState(null);
  const [error, setError] = useState(null);
  const [cfg, setCfg] = useState({ mode: "replay", window_s: 10, duration_s: 300, host: "rrc00" });
  const [tick, setTick] = useState(0);
  const navigate = useNavigate();
  const stream = useApi("/api/incidents", { limit: 20, sort: "time", source: "stream" }, [tick]);

  useEffect(() => {
    if (HOSTED) return undefined;
    let alive = true;
    const poll = () =>
      api.get("/api/realtime/status")
        .then((s) => { if (alive) { setStatus(s); setError(null); } })
        .catch((e) => alive && setError(e));
    poll();
    const id = setInterval(() => { poll(); setTick((t) => t + 1); }, 3000);
    return () => { alive = false; clearInterval(id); };
  }, []);

  const start = async () => {
    setError(null);
    try {
      const body = { mode: cfg.mode, window_s: Number(cfg.window_s), duration_s: Number(cfg.duration_s) };
      if (cfg.mode === "live" && cfg.host) body.host = cfg.host;
      setStatus(await api.post("/api/realtime/start", body));
    } catch (e) {
      setError(e);
    }
  };
  const stop = async () => setStatus(await api.post("/api/realtime/stop"));

  const running = status?.running;
  const items = stream.data?.items || [];

  return (
    <div className="flex flex-col gap-4">
      <h1 className="text-[20px] font-semibold m-0">Real-time detection</h1>
      <p className="text-[14px] text-ink-2 m-0 max-w-[820px]">
        Streams BGP updates through the online Half-Space Trees detector and a per-update
        private/reserved-ASN check. <strong>Live</strong> connects to RIPE RIS Live;{" "}
        <strong>Replay</strong> re-plays the stored cleaned data as a stream, which is the reproducible way to
        demonstrate the detector.
      </p>

      {HOSTED ? (
        <Panel title="Not available in this demo">
          <p className="text-[14px] text-ink-2 m-0">
            Real-time detection needs the Python backend, which this hosted copy does not have. To try it, run the
            project on your own computer. The incidents below were recorded from an earlier replay.
          </p>
        </Panel>
      ) : (
      <Panel title="Stream control">
        <div className="flex flex-wrap items-end gap-3">
          <label className="flex flex-col gap-1 text-[13px] text-ink-2">Source
            <select value={cfg.mode} disabled={running} onChange={(e) => setCfg({ ...cfg, mode: e.target.value })}>
              <option value="replay">Replay stored data</option>
              <option value="live">RIPE RIS Live</option>
            </select>
          </label>
          {cfg.mode === "live" && (
            <label className="flex flex-col gap-1 text-[13px] text-ink-2">Collector
              <input value={cfg.host} disabled={running} className="w-24" pattern="rrc\d{2}"
                     onChange={(e) => setCfg({ ...cfg, host: e.target.value })} />
            </label>
          )}
          <label className="flex flex-col gap-1 text-[13px] text-ink-2">Window (s)
            <input type="number" min={5} max={3600} value={cfg.window_s} disabled={running} className="w-24"
                   onChange={(e) => setCfg({ ...cfg, window_s: e.target.value })} />
          </label>
          <label className="flex flex-col gap-1 text-[13px] text-ink-2">Run for (s)
            <input type="number" min={10} max={21600} value={cfg.duration_s} disabled={running} className="w-28"
                   onChange={(e) => setCfg({ ...cfg, duration_s: e.target.value })} />
          </label>
          {running
            ? <button className="btn" onClick={stop}>Stop</button>
            : <button className="btn btn-primary" onClick={start}>Start</button>}
          <span className="text-[13px] text-ink-2" role="status">
            {running ? `Running (${status.mode})` : status?.finished_at ? `Stopped ${fmt.time(status.finished_at)}` : "Idle"}
          </span>
        </div>
      </Panel>
      )}

      <ErrorNote error={error} />

      {status && status.records !== undefined && (
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
          <StatTile label="Records processed" value={fmt.compact(status.records)} sub={`${fmt.int(status.records_per_s)} per second`} />
          <StatTile label="Windows scored" value={fmt.int(status.windows)}
                    sub={status.learning ? `learning: needs ~${status.hst_reference_windows ?? 250} windows` : "baseline established"} />
          <StatTile label="Model alerts" value={fmt.int(status.alerts)} sub="Half-Space Trees" />
          <StatTile label="Rule alerts" value={fmt.int(status.rule_alerts)} sub="private/reserved ASN in path" />
        </div>
      )}
      {status && status.records > 0 && (
        <div className="card p-4 flex flex-col gap-2">
          <ProgressMeter value={status.windows} max={status.hst_reference_windows ?? 250}
                         label={status.learning ? "Model warm-up (Half-Space Trees reference window)" : "Model warm-up complete"} />
          {status.learning && (
            <p className="text-[12px] text-muted m-0">
              While learning, a quiet stream means "not enough history yet", not "nothing anomalous".
            </p>
          )}
        </div>
      )}
      {status?.error && <ErrorNote error={{ message: status.error, status: 0 }} />}

      <Panel title="Recent stream incidents">
        {items.length === 0 ? (
          <div className="text-[13px] text-muted py-4">No stream incidents yet.</div>
        ) : (
          <div className="overflow-x-auto">
          <table className="data">
            <thead><tr><th>Severity</th><th>Type</th><th>Summary</th><th className="tnum">Alerts</th><th>Last seen</th></tr></thead>
            <tbody>
              {items.map((i) => (
                <tr key={i.id} className="clickable" onClick={() => navigate(`/incidents/${i.id}`)}>
                  <td><SeverityBadge severity={i.severity} /></td>
                  <td><TypeTag type={i.incident_type} /></td>
                  <td className="text-[13px]">{i.summary}</td>
                  <td className="tnum">{fmt.int(i.n_alerts)}</td>
                  <td className="text-[13px] whitespace-nowrap">{fmt.time(i.end_time)}</td>
                </tr>
              ))}
            </tbody>
          </table>
          </div>
        )}
      </Panel>
    </div>
  );
}
