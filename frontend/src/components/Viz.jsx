import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import {
  Area, Bar, BarChart, Brush, CartesianGrid, ComposedChart, Line, ReferenceLine,
  ResponsiveContainer, Scatter, Tooltip, XAxis, YAxis,
} from "recharts";
import { SEVERITIES, TYPE_LABEL, fmt } from "../api";
import { SeverityBadge } from "./ui";

const axis = { stroke: "var(--axis)", tick: { fill: "var(--muted)", fontSize: 11 }, tickLine: false };
const SEV_COLOR = (s) => `var(--sev-${s})`;
const cap = (s) => s[0].toUpperCase() + s.slice(1);

export function Legend({ items, shape = "line" }) {
  return (
    <div className="flex flex-wrap gap-x-4 gap-y-1 text-[12px] text-ink-2">
      {items.map(([label, color]) => (
        <span key={label} className="flex items-center gap-1.5">
          <span
            className={shape === "dot" ? "inline-block h-2 w-2 rounded-full" : shape === "box"
              ? "inline-block h-2.5 w-2.5 rounded-sm" : "inline-block h-[3px] w-3 rounded"}
            style={{ background: color }}
          />
          {label}
        </span>
      ))}
    </div>
  );
}

function TipCard({ title, rows }) {
  return (
    <div className="card px-3 py-2 text-[12px] shadow-md" style={{ minWidth: 170 }}>
      <div className="text-muted mb-1">{title}</div>
      {rows.map(([label, value, color]) => (
        <div key={label} className="flex items-center justify-between gap-4">
          <span className="flex items-center gap-1.5 text-ink-2">
            {color && <span className="inline-block h-2 w-2 rounded-full" style={{ background: color }} />}
            {label}
          </span>
          <span className="tnum font-medium text-ink">{value}</span>
        </div>
      ))}
    </div>
  );
}

// ---------------------------------------------------------------------------
// KPI building blocks
// ---------------------------------------------------------------------------

export function Sparkline({ values, color = "var(--series-1)", height = 32 }) {
  const pts = useMemo(() => {
    if (!values?.length) return "";
    const step = Math.max(1, Math.floor(values.length / 120));
    const v = values.filter((_, i) => i % step === 0);
    const max = Math.max(...v), min = Math.min(...v);
    return v.map((y, i) => `${(i / (v.length - 1 || 1)) * 100},${100 - ((y - min) / (max - min || 1)) * 100}`).join(" ");
  }, [values]);
  if (!pts) return null;
  return (
    <svg viewBox="0 0 100 100" preserveAspectRatio="none" style={{ width: "100%", height }} aria-hidden>
      <polyline points={pts} fill="none" stroke={color} strokeWidth="2" vectorEffect="non-scaling-stroke"
                strokeLinejoin="round" strokeLinecap="round" />
    </svg>
  );
}

export function SeverityMixBar({ counts, height = 8 }) {
  const total = SEVERITIES.reduce((a, s) => a + (counts?.[s] || 0), 0) || 1;
  return (
    <div className="flex w-full overflow-hidden rounded" style={{ height, gap: 2 }}
         role="img" aria-label={SEVERITIES.map((s) => `${counts?.[s] || 0} ${s}`).join(", ")}>
      {SEVERITIES.map((s) => (counts?.[s] ? (
        <div key={s} title={`${cap(s)}: ${fmt.int(counts[s])}`}
             style={{ width: `${Math.max(1.5, (100 * counts[s]) / total)}%`, background: SEV_COLOR(s) }} />
      ) : null))}
    </div>
  );
}

export function KpiTile({ label, value, sub, children, tone }) {
  return (
    <div className="card p-4 flex flex-col gap-1 min-w-0">
      <div className="flex items-center justify-between gap-2">
        <span className="text-[13px] text-ink-2">{label}</span>
        {tone && <span className="h-2 w-2 rounded-full" style={{ background: tone }} aria-hidden />}
      </div>
      <div className="text-[28px] font-semibold leading-tight tnum">{value}</div>
      {sub && <div className="text-[12px] text-muted">{sub}</div>}
      {children && <div className="mt-1">{children}</div>}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Activity + anomaly score, zoomable (shared syncId keeps both in step)
// ---------------------------------------------------------------------------

export function ActivityTimeline({ data, threshold }) {
  const rows = useMemo(() => (data || []).map((d) => {
    const level = d.anomaly_score == null ? null : -d.anomaly_score;
    return {
      t: d.window_start,
      announcements: d.announcements,
      withdrawals: d.withdrawals,
      level,
      anomalous: d.classification === "anomalous" ? level : null,
      suspicious: d.classification === "suspicious" ? level : null,
      cls: d.classification,
    };
  }), [data]);

  const tip = ({ active, payload, label }) => {
    if (!active || !payload?.length) return null;
    const r = payload[0].payload;
    return (
      <TipCard title={fmt.time(label)} rows={[
        ["Announcements", fmt.int(r.announcements), "var(--series-1)"],
        ["Withdrawals", fmt.int(r.withdrawals), "var(--series-2)"],
        ["Anomaly level", r.level == null ? "-" : r.level.toFixed(3)],
        ["Model verdict", r.cls ?? "-"],
      ]} />
    );
  };

  return (
    <div className="flex flex-col gap-1">
      <Legend items={[["Announcements", "var(--series-1)"], ["Withdrawals", "var(--series-2)"]]} />
      <ResponsiveContainer width="100%" height={210}>
        <ComposedChart data={rows} syncId="activity" margin={{ top: 6, right: 12, left: 0, bottom: 0 }}>
          <CartesianGrid stroke="var(--grid)" vertical={false} />
          <XAxis dataKey="t" tickFormatter={fmt.clock} {...axis} minTickGap={50} hide />
          <YAxis tickFormatter={fmt.compact} {...axis} axisLine={false} width={48} />
          <Tooltip content={tip} cursor={{ stroke: "var(--axis)" }} />
          <Area type="monotone" dataKey="announcements" stroke="var(--series-1)" strokeWidth={1.5}
                fill="var(--series-1)" fillOpacity={0.1} isAnimationActive={false} />
          <Area type="monotone" dataKey="withdrawals" stroke="var(--series-2)" strokeWidth={1.5}
                fill="var(--series-2)" fillOpacity={0.1} isAnimationActive={false} />
        </ComposedChart>
      </ResponsiveContainer>
      <div className="flex flex-wrap items-center justify-between gap-2 mt-1">
        <span className="text-[12px] text-ink-2 font-medium">Anomaly level (Isolation Forest, collector-wide)</span>
        <Legend shape="dot" items={[["Anomalous window", "var(--sev-critical)"], ["Suspicious window", "var(--sev-high)"]]} />
      </div>
      <ResponsiveContainer width="100%" height={150}>
        <ComposedChart data={rows} syncId="activity" margin={{ top: 6, right: 12, left: 0, bottom: 0 }}>
          <CartesianGrid stroke="var(--grid)" vertical={false} />
          <XAxis dataKey="t" tickFormatter={fmt.clock} {...axis} minTickGap={50} />
          <YAxis {...axis} axisLine={false} width={48} tickFormatter={(v) => v.toFixed(2)} />
          <Tooltip content={tip} cursor={{ stroke: "var(--axis)" }} />
          {threshold != null && (
            <ReferenceLine y={-threshold} stroke="var(--sev-critical)" strokeDasharray="0" strokeOpacity={0.5}
                           label={{ value: "anomalous", position: "insideTopRight", fill: "var(--muted)", fontSize: 10 }} />
          )}
          <Line type="monotone" dataKey="level" stroke="var(--ink-2)" strokeWidth={1.5} dot={false}
                isAnimationActive={false} />
          <Scatter dataKey="suspicious" fill="var(--sev-high)" stroke="var(--surface)" strokeWidth={2}
                   shape="circle" isAnimationActive={false} />
          <Scatter dataKey="anomalous" fill="var(--sev-critical)" stroke="var(--surface)" strokeWidth={2}
                   shape="circle" isAnimationActive={false} />
          <Brush dataKey="t" height={22} travellerWidth={8} stroke="var(--axis)" fill="var(--surface-2)"
                 tickFormatter={fmt.clock} />
        </ComposedChart>
      </ResponsiveContainer>
      <p className="text-[11px] text-muted m-0">Drag the handles under the lower chart to zoom both charts.</p>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Alert heatmap: one row per hour, one cell per minute
// ---------------------------------------------------------------------------

// Severity weights for the heatmap's alert load. Chronic background alerts
// (e.g. a private ASN that stays in paths all day) make "contains a critical
// alert" true for most minutes, so colour encodes weighted load and only the
// heaviest minutes are marked.
const LOAD_WEIGHT = { critical: 10, high: 4, medium: 1.5, low: 0.2 };
const SPIKE_QUANTILE = 0.98;

export function AlertHeatmap({ timeline }) {
  const [hover, setHover] = useState(null);
  const { rows, lo, hi, spike } = useMemo(() => {
    const byHour = new Map();
    const loads = [];
    for (const d of timeline || []) {
      const t = new Date(d.window_start);
      const hourKey = d.window_start.slice(0, 13);
      if (!byHour.has(hourKey)) byHour.set(hourKey, { key: hourKey, date: t, cells: Array(60).fill(null) });
      const total = SEVERITIES.reduce((a, s) => a + (d[s] || 0), 0);
      const load = SEVERITIES.reduce((a, s) => a + LOAD_WEIGHT[s] * (d[s] || 0), 0);
      loads.push(load);
      byHour.get(hourKey).cells[t.getUTCMinutes()] = { ...d, total, load };
    }
    const sorted = loads.filter((v) => v > 0).sort((a, b) => a - b);
    const q = (p) => sorted[Math.floor(p * (sorted.length - 1))] ?? 1;
    return {
      rows: [...byHour.values()].sort((a, b) => a.date - b.date),
      // Colour range spans the 5th–99th percentile (log domain), so a single
      // extreme minute does not wash every other cell into one shade.
      lo: Math.log1p(q(0.05)),
      hi: Math.log1p(q(0.99)),
      spike: q(SPIKE_QUANTILE),
    };
  }, [timeline]);

  if (!rows.length) return <div className="text-muted text-sm py-6">No alerts.</div>;
  const scale = (n) => {
    if (!n) return 0;
    const t = Math.min(1, Math.max(0, (Math.log1p(n) - lo) / Math.max(1e-9, hi - lo)));
    return 8 + 92 * t;
  };
  const multiDay = new Set(rows.map((r) => r.key.slice(0, 10))).size > 1;

  return (
    <div className="relative">
      <div className="grid gap-[2px]" style={{ gridTemplateColumns: "44px repeat(60, minmax(0, 1fr))" }}
           onMouseLeave={() => setHover(null)}>
        <div />
        {Array.from({ length: 60 }, (_, m) => (
          <div key={m} className="text-[10px] text-muted text-left" style={{ visibility: m % 15 ? "hidden" : "visible" }}>
            :{String(m).padStart(2, "0")}
          </div>
        ))}
        {rows.map((r, ri) => (
          <div key={r.key} className="contents">
            <div className="text-[10px] text-muted pr-1 text-right self-center tnum">
              {(ri % 3 === 0 || rows.length <= 12) &&
                (multiDay ? `${r.key.slice(5, 10)} ` : "") + `${r.key.slice(11, 13)}:00`}
            </div>
            {r.cells.map((c, m) => {
              const isSpike = c && c.load >= spike && c.load > 0;
              return (
                <div key={m} className="heat-cell relative"
                     style={{
                       background: c?.load
                         ? `color-mix(in srgb, var(--series-1) ${scale(c.load)}%, var(--surface-2))`
                         : "var(--surface-2)",
                     }}
                     onMouseEnter={(e) => c && setHover({ c, x: e.currentTarget.offsetLeft, y: e.currentTarget.offsetTop })}>
                  {isSpike ? (
                    <span className="absolute inset-0 m-auto rounded-full" aria-hidden
                          style={{ width: 6, height: 6, background: "var(--sev-critical)",
                                   boxShadow: "0 0 0 1.5px var(--surface)" }} />
                  ) : null}
                </div>
              );
            })}
          </div>
        ))}
      </div>
      {hover && (
        <div className="absolute z-10 pointer-events-none"
             style={hover.x > 600 ? { right: `calc(100% - ${hover.x - 8}px)`, top: hover.y + 14 }
                                  : { left: hover.x + 14, top: hover.y + 14 }}>
          <TipCard title={fmt.time(hover.c.window_start)}
                   rows={[["All alerts", fmt.int(hover.c.total)],
                          ...SEVERITIES.filter((s) => hover.c[s]).map((s) => [cap(s), fmt.int(hover.c[s]), SEV_COLOR(s)]),
                          ["Weighted load", fmt.int(Math.round(hover.c.load))]]} />
        </div>
      )}
      <div className="flex flex-wrap items-center gap-x-5 gap-y-1 mt-3 text-[12px] text-ink-2">
        <span className="flex items-center gap-2">
          Lighter
          <span className="inline-block h-2.5 w-28 rounded"
                style={{ background: "linear-gradient(90deg, color-mix(in srgb, var(--series-1) 10%, var(--surface-2)), var(--series-1))" }} />
          Heavier alert load (severity-weighted, log scale, 5th–99th percentile)
        </span>
        <Legend shape="dot" items={[["Top 2% busiest minutes", "var(--sev-critical)"]]} />
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Incidents per hour, stacked by severity
// ---------------------------------------------------------------------------

export function HourlyIncidents({ data, includeLow }) {
  const sevs = (includeLow ? SEVERITIES : SEVERITIES.filter((s) => s !== "low")).slice().reverse();
  const tip = ({ active, payload, label }) => {
    if (!active || !payload?.length) return null;
    return <TipCard title={fmt.time(label)}
                    rows={payload.slice().reverse().map((p) => [p.name, fmt.int(p.value), p.color])} />;
  };
  return (
    <div className="flex flex-col gap-2">
      <Legend shape="box" items={sevs.slice().reverse().map((s) => [cap(s), SEV_COLOR(s)])} />
      <ResponsiveContainer width="100%" height={190}>
        <BarChart data={data || []} margin={{ top: 4, right: 8, left: 0, bottom: 0 }}>
          <CartesianGrid stroke="var(--grid)" vertical={false} />
          <XAxis dataKey="hour" tickFormatter={fmt.clock} {...axis} minTickGap={30} />
          <YAxis {...axis} axisLine={false} width={40} allowDecimals={false} tickFormatter={fmt.compact} />
          <Tooltip content={tip} cursor={{ fill: "var(--surface-2)" }} />
          {sevs.map((s, i) => (
            <Bar key={s} dataKey={s} name={cap(s)} stackId="a" fill={SEV_COLOR(s)} stroke="var(--surface)"
                 strokeWidth={1} maxBarSize={22} isAnimationActive={false}
                 radius={i === sevs.length - 1 ? [4, 4, 0, 0] : 0} />
          ))}
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Incident types, each bar split by severity
// ---------------------------------------------------------------------------

export function TypeSeverityBars({ rows }) {
  const byType = useMemo(() => {
    const m = new Map();
    for (const r of rows || []) {
      const e = m.get(r.type) || { type: r.type, total: 0 };
      e[r.severity] = (e[r.severity] || 0) + r.count;
      e.total += r.count;
      m.set(r.type, e);
    }
    return [...m.values()].sort((a, b) => b.total - a.total);
  }, [rows]);
  const max = Math.max(1, ...byType.map((t) => t.total));
  return (
    <div className="flex flex-col gap-2.5">
      {byType.map((t) => (
        <Link key={t.type} to={`/incidents?type=${t.type}`} className="no-underline text-ink group">
          <div className="flex justify-between text-[13px] mb-1">
            <span className="group-hover:underline">{TYPE_LABEL[t.type] ?? t.type}</span>
            <span className="tnum text-ink-2">{fmt.int(t.total)}</span>
          </div>
          <div className="flex h-2.5 rounded overflow-hidden" style={{ width: `${Math.max(3, (100 * Math.sqrt(t.total)) / Math.sqrt(max))}%`, gap: 2 }}>
            {SEVERITIES.map((s) => (t[s] ? (
              <div key={s} title={`${cap(s)}: ${fmt.int(t[s])}`}
                   style={{ flexGrow: t[s], minWidth: 3, background: SEV_COLOR(s) }} />
            ) : null))}
          </div>
        </Link>
      ))}
      <p className="text-[11px] text-muted m-0">Bar length on a square-root scale; segments show severity.</p>
    </div>
  );
}

// ---------------------------------------------------------------------------
// ASes with most incidents
// ---------------------------------------------------------------------------

export function TopAsnBars({ rows }) {
  const max = Math.max(1, ...(rows || []).map((r) => r.incidents));
  return (
    <div className="flex flex-col gap-2">
      {(rows || []).map((r) => (
        <div key={r.asn} className="grid grid-cols-[88px_1fr_auto] items-center gap-3 text-[13px]">
          <Link to={`/lookup?q=AS${r.asn}`} className="font-mono text-accent no-underline hover:underline">AS{r.asn}</Link>
          <div className="min-w-0">
            <div className="h-2.5 rounded-r" style={{ width: `${(100 * r.incidents) / max}%`, background: "var(--series-1)", minWidth: 3 }}
                 title={`${r.incidents} incidents, ${fmt.int(r.prefixes)} prefixes`} />
            <div className="text-[11px] text-muted truncate mt-0.5">
              {Object.entries(r.types).map(([t, n]) => `${TYPE_LABEL[t] ?? t} ${n}`).join(" · ")}
            </div>
          </div>
          <div className="flex items-center gap-2">
            <span className="tnum text-ink-2 w-8 text-right">{r.incidents}</span>
            <SeverityBadge severity={r.severity} />
          </div>
        </div>
      ))}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Detector comparison (average precision with chance level)
// ---------------------------------------------------------------------------

export function DetectorBars({ results }) {
  const rows = (results || []).filter((r) => r.avg_precision != null)
    .map((r) => ({ name: r.detector, ap: r.avg_precision, auc: r.roc_auc }))
    .sort((a, b) => b.ap - a.ap);
  const chance = results?.[0]?.prevalence;
  const max = Math.max(chance || 0, ...rows.map((r) => r.ap)) * 1.15 || 1;
  return (
    <div className="flex flex-col gap-2">
      {rows.map((r) => (
        <div key={r.name} className="grid grid-cols-[170px_1fr_60px] items-center gap-3 text-[13px]">
          <span className="truncate">{r.name}</span>
          <div className="relative h-3">
            <div className="h-full rounded-r" style={{ width: `${(100 * r.ap) / max}%`, background: "var(--series-1)" }} />
            {chance != null && (
              <div className="absolute top-[-3px] bottom-[-3px] w-px" style={{ left: `${(100 * chance) / max}%`, background: "var(--ink-2)" }} />
            )}
          </div>
          <span className="tnum text-right">{r.ap.toFixed(4)}</span>
        </div>
      ))}
      {chance != null && (
        <div className="text-[11px] text-muted">Vertical line = chance (prevalence {(100 * chance).toFixed(2)}%).</div>
      )}
    </div>
  );
}

/** Score breakdown: each evidence component as a thin bar on a 0-1 scale. */
export function ComponentBars({ components }) {
  const rows = Object.entries(components || {}).sort((a, b) => b[1] - a[1]);
  return (
    <div className="flex flex-col gap-1">
      {rows.map(([k, v]) => (
        <div key={k} className="grid grid-cols-[150px_1fr_40px] items-center gap-2 text-[12px]">
          <span className="text-ink-2 truncate font-mono">{k}</span>
          <div className="h-2 rounded" style={{ background: "var(--grid)" }}>
            <div className="h-full rounded" style={{ width: `${100 * v}%`, background: "var(--series-1)" }} />
          </div>
          <span className="tnum text-right">{v.toFixed(2)}</span>
        </div>
      ))}
    </div>
  );
}

export function ProgressMeter({ value, max, label }) {
  const pct = Math.min(100, (100 * (value || 0)) / (max || 1));
  return (
    <div>
      <div className="flex justify-between text-[12px] text-ink-2 mb-1">
        <span>{label}</span><span className="tnum">{Math.round(pct)}%</span>
      </div>
      <div className="h-2 rounded" style={{ background: "color-mix(in srgb, var(--series-1) 18%, var(--surface-2))" }}>
        <div className="h-full rounded" style={{ width: `${pct}%`, background: "var(--series-1)" }} />
      </div>
    </div>
  );
}

export { SEV_COLOR };
