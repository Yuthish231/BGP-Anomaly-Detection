import { fmt, useApi } from "../api";
import { ErrorNote, Loading, Panel } from "../components/ui";
import { DetectorBars } from "../components/Viz";

const METRICS = [
  ["avg_precision", "Avg. precision"],
  ["roc_auc", "ROC-AUC"],
  ["precision_at_10", "P@10"],
  ["recall", "Recall"],
  ["fpr", "FPR"],
];

export default function Models() {
  const models = useApi("/api/models");
  const cmp = useApi("/api/models/comparison");
  const runs = useApi("/api/runs");

  if (models.error) return <ErrorNote error={models.error} />;

  const results = cmp.data?.results || [];
  const best = Object.fromEntries(
    METRICS.map(([k]) => [k, k === "fpr" ? Math.min(...results.map((r) => r[k] ?? Infinity))
                                         : Math.max(...results.map((r) => r[k] ?? -Infinity))]),
  );

  return (
    <div className="flex flex-col gap-4">
      <h1 className="text-[20px] font-semibold m-0">Models and runs</h1>

      <Panel
        title="Detector comparison"
        subtitle={cmp.data ? `${cmp.data.file} · prevalence ${(100 * (results[0]?.prevalence ?? 0)).toFixed(2)}% · chance AP = prevalence` : undefined}
      >
        {cmp.loading ? <Loading /> : !results.length ? (
          <div className="text-[13px] text-muted">No comparison run yet: <code>python -m src.pipeline --inject --compare</code></div>
        ) : (
          <div className="overflow-x-auto">
            <div className="mb-4 max-w-[720px]">
              <div className="text-[12px] text-muted mb-2">Average precision (higher is better)</div>
              <DetectorBars results={results} />
            </div>
            <table className="data">
              <thead>
                <tr><th>Detector</th>{METRICS.map(([, l]) => <th key={l} className="tnum">{l}</th>)}<th className="tnum">Fit + score (s)</th></tr>
              </thead>
              <tbody>
                {results.map((r) => (
                  <tr key={r.detector}>
                    <td className="font-medium">{r.detector}</td>
                    {METRICS.map(([k]) => (
                      <td key={k} className={`tnum ${r[k] === best[k] ? "font-semibold" : ""}`}>
                        {r[k] == null ? "-" : r[k].toFixed(4)}
                      </td>
                    ))}
                    <td className="tnum">{r.fit_score_s?.toFixed(1)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <p className="text-[12px] text-muted mt-2 mb-0">
              Bold = best per column. Computed on the small development sample; not a reportable result.
            </p>
          </div>
        )}
      </Panel>

      <Panel title="Trained models">
        {!models.data ? <Loading /> : (
          <div className="grid md:grid-cols-3 gap-3">
            {models.data.map((m) => (
              <div key={m.name} className="rounded-lg p-3" style={{ background: "var(--surface-2)" }}>
                <div className="font-semibold text-[14px]">{m.name}</div>
                <div className="text-[12px] text-muted">{m.model_type || m.algorithm || ""} · {fmt.time(m.created_utc)}</div>
                <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5 text-[12px] mt-2 mb-0">
                  <dt className="text-muted">Training rows</dt><dd className="m-0 tnum">{fmt.int(m.n_training_rows ?? m.n_rows)}</dd>
                  <dt className="text-muted">Features</dt><dd className="m-0 tnum">{m.feature_cols?.length ?? m.features?.length ?? "-"}</dd>
                  {m.contamination != null && <><dt className="text-muted">Contamination</dt><dd className="m-0 tnum">{m.contamination}</dd></>}
                  {m.random_seed != null && <><dt className="text-muted">Seed</dt><dd className="m-0 tnum">{m.random_seed}</dd></>}
                </dl>
              </div>
            ))}
          </div>
        )}
      </Panel>

      <Panel title="Published pipeline runs">
        {!runs.data ? <Loading /> : (
          <div className="overflow-x-auto"><table className="data">
            <thead><tr><th>Run</th><th>Finished</th><th>Collector</th><th>Window</th><th className="tnum">Incidents</th><th className="tnum">Alerts</th><th>Stages</th></tr></thead>
            <tbody>
              {runs.data.map((r) => (
                <tr key={r.id}>
                  <td className="tnum">#{r.id}</td>
                  <td className="text-[13px]">{fmt.time(r.finished_at || r.started_at)}</td>
                  <td>{r.collector}</td>
                  <td>{r.window}</td>
                  <td className="tnum">{fmt.int(r.n_incidents)}</td>
                  <td className="tnum">{fmt.int(r.n_alerts)}</td>
                  <td className="text-[12px] text-ink-2">
                    {r.stages.map((s) => `${s.stage} ${s.seconds}s`).join(" · ")}
                  </td>
                </tr>
              ))}
            </tbody>
          </table></div>
        )}
      </Panel>
    </div>
  );
}
