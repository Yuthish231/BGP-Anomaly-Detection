import { Link } from "react-router-dom";
import { STATUS_LABEL, TYPE_LABEL } from "../api";

const SEV_ICON = { critical: "!!", high: "!", medium: "~", low: "i", info: "i" };

export function SeverityBadge({ severity }) {
  const color = `var(--sev-${severity}, var(--muted))`;
  return (
    <span className="inline-flex items-center gap-1.5 text-[13px] whitespace-nowrap">
      <span
        aria-hidden
        className="inline-flex h-4 min-w-4 px-1 items-center justify-center rounded text-[10px] font-bold text-white"
        style={{ background: color, color: severity === "medium" ? "#0b0b0b" : "#fff" }}
      >
        {SEV_ICON[severity] ?? "i"}
      </span>
      <span className="capitalize">{severity}</span>
    </span>
  );
}

export function TypeTag({ type }) {
  return (
    <span className="inline-block rounded px-1.5 py-0.5 text-[12px] bg-surface-2 text-ink-2 whitespace-nowrap">
      {TYPE_LABEL[type] ?? type}
    </span>
  );
}

export function StatusTag({ status }) {
  const strong = status === "confirmed";
  return (
    <span
      className={`text-[13px] whitespace-nowrap ${strong ? "font-semibold" : "text-ink-2"}`}
      style={status === "false_positive" ? { textDecoration: "line-through" } : undefined}
    >
      {STATUS_LABEL[status] ?? status}
    </span>
  );
}

export function StatTile({ label, value, sub }) {
  return (
    <div className="card p-4">
      <div className="text-[13px] text-ink-2">{label}</div>
      <div className="mt-1 text-[28px] font-semibold leading-tight">{value}</div>
      {sub && <div className="mt-1 text-[12px] text-muted">{sub}</div>}
    </div>
  );
}

export function Panel({ title, subtitle, actions, children, className = "" }) {
  return (
    <section className={`card min-w-0 ${className}`}>
      {(title || actions) && (
        <header className="flex items-start justify-between gap-3 px-4 pt-3.5 pb-2">
          <div>
            {title && <h2 className="text-[15px] font-semibold m-0">{title}</h2>}
            {subtitle && <p className="text-[12px] text-muted m-0 mt-0.5">{subtitle}</p>}
          </div>
          {actions}
        </header>
      )}
      <div className="px-4 pb-4">{children}</div>
    </section>
  );
}

export function AsnLink({ asn }) {
  if (!asn) return <span className="text-muted">-</span>;
  return (
    <Link to={`/lookup?q=AS${asn}`} className="font-mono text-[13px] text-accent no-underline hover:underline">
      AS{asn}
    </Link>
  );
}

export function PrefixLink({ prefix }) {
  if (!prefix || prefix.startsWith("(")) return <span className="text-ink-2 text-[13px]">{prefix || "-"}</span>;
  return (
    <Link to={`/lookup?q=${encodeURIComponent(prefix)}`} className="font-mono text-[13px] text-accent no-underline hover:underline">
      {prefix}
    </Link>
  );
}

export function Loading({ what = "Loading" }) {
  return <div className="py-10 text-center text-muted text-sm">{what}...</div>;
}

export function ErrorNote({ error }) {
  if (!error) return null;
  return (
    <div className="card p-4 text-sm" role="alert" style={{ borderColor: "var(--sev-critical)" }}>
      <strong>Could not load data.</strong> {error.message}
      {error.status === undefined && (
        <div className="text-muted mt-1">Is the API running? <code>uvicorn backend.main:app --port 8000</code></div>
      )}
    </div>
  );
}

export function Empty({ children }) {
  return <div className="py-8 text-center text-muted text-sm">{children}</div>;
}
