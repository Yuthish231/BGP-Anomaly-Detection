import {
  Bar, BarChart, CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from "recharts";
import { SEVERITIES, TYPE_LABEL, fmt } from "../api";

const axisProps = {
  stroke: "var(--axis)",
  tick: { fill: "var(--muted)", fontSize: 11 },
  tickLine: false,
};

function TooltipCard({ active, payload, label, title }) {
  if (!active || !payload?.length) return null;
  return (
    <div className="card px-3 py-2 text-[12px] shadow-sm" style={{ minWidth: 150 }}>
      <div className="text-muted mb-1">{title ? title(label) : label}</div>
      {payload.map((p) => (
        <div key={p.dataKey} className="flex items-center justify-between gap-4">
          <span className="flex items-center gap-1.5 text-ink-2">
            <span className="inline-block h-2 w-2 rounded-full" style={{ background: p.color }} />
            {p.name}
          </span>
          <span className="tnum font-medium text-ink">{fmt.int(p.value)}</span>
        </div>
      ))}
    </div>
  );
}

function Legend({ items }) {
  return (
    <div className="flex flex-wrap gap-x-4 gap-y-1 text-[12px] text-ink-2 mb-2">
      {items.map(([label, color]) => (
        <span key={label} className="flex items-center gap-1.5">
          <span className="inline-block h-[3px] w-3 rounded" style={{ background: color }} />
          {label}
        </span>
      ))}
    </div>
  );
}

export function ActivityChart({ data }) {
  const rows = (data || []).map((d) => ({ ...d, t: d.window_start }));
  return (
    <div>
      <Legend items={[["Announcements", "var(--series-1)"], ["Withdrawals", "var(--series-2)"]]} />
      <ResponsiveContainer width="100%" height={220}>
        <LineChart data={rows} margin={{ top: 6, right: 12, left: 0, bottom: 0 }}>
          <CartesianGrid stroke="var(--grid)" vertical={false} />
          <XAxis dataKey="t" tickFormatter={fmt.clock} {...axisProps} minTickGap={40} />
          <YAxis tickFormatter={fmt.compact} {...axisProps} axisLine={false} width={48} />
          <Tooltip content={<TooltipCard title={fmt.time} />} cursor={{ stroke: "var(--axis)" }} />
          <Line type="monotone" dataKey="announcements" name="Announcements" stroke="var(--series-1)"
                strokeWidth={2} dot={false} activeDot={{ r: 4, strokeWidth: 2, stroke: "var(--surface)" }} />
          <Line type="monotone" dataKey="withdrawals" name="Withdrawals" stroke="var(--series-2)"
                strokeWidth={2} dot={false} activeDot={{ r: 4, strokeWidth: 2, stroke: "var(--surface)" }} />
        </LineChart>
      </ResponsiveContainer>
    </div>
  );
}

export function AlertTimeline({ data }) {
  const sevs = [...SEVERITIES].reverse();
  const rows = (data || []).map((d) => ({ ...d, t: d.window_start }));
  const n = rows.length || 1;
  const barSize = Math.max(3, Math.min(24, Math.floor(600 / n) - 2));
  return (
    <div>
      <Legend items={SEVERITIES.map((s) => [s[0].toUpperCase() + s.slice(1), `var(--sev-${s})`])} />
      <ResponsiveContainer width="100%" height={220}>
        <BarChart data={rows} margin={{ top: 6, right: 12, left: 0, bottom: 0 }} barCategoryGap={2}>
          <CartesianGrid stroke="var(--grid)" vertical={false} />
          <XAxis dataKey="t" tickFormatter={fmt.clock} {...axisProps} minTickGap={40} />
          <YAxis allowDecimals={false} {...axisProps} axisLine={false} width={40} />
          <Tooltip content={<TooltipCard title={fmt.time} />} cursor={{ fill: "var(--surface-2)" }} />
          {sevs.map((s, i) => (
            <Bar key={s} dataKey={s} name={s[0].toUpperCase() + s.slice(1)} stackId="a"
                 fill={`var(--sev-${s})`} stroke="var(--surface)" strokeWidth={1}
                 barSize={barSize} radius={i === sevs.length - 1 ? [4, 4, 0, 0] : 0} />
          ))}
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

export function TypeBars({ counts }) {
  const rows = Object.entries(counts || {})
    .map(([k, v]) => ({ type: TYPE_LABEL[k] ?? k, count: v }))
    .sort((a, b) => b.count - a.count);
  const max = Math.max(1, ...rows.map((r) => r.count));
  return (
    <div className="flex flex-col gap-2" role="table" aria-label="Incidents by type">
      {rows.map((r) => (
        <div key={r.type} className="grid grid-cols-[140px_1fr_48px] items-center gap-3 text-[13px]" role="row">
          <span className="text-ink-2 truncate" role="cell">{r.type}</span>
          <div className="h-3.5" role="cell" title={`${r.type}: ${r.count}`}>
            <div className="h-full" style={{
              width: `${Math.max(2, (100 * r.count) / max)}%`, background: "var(--series-1)",
              borderRadius: "0 4px 4px 0",
            }} />
          </div>
          <span className="tnum text-right" role="cell">{fmt.int(r.count)}</span>
        </div>
      ))}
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
