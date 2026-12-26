import { useCallback, useEffect, useState } from "react";

// True in the build for static hosting (npm run build:hosted): there is no
// backend, so reads come from exported files and nothing can be changed.
export const HOSTED = import.meta.env.MODE === "hosted";

async function request(path, options = {}) {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    ...options,
  });
  if (!res.ok) {
    let detail = res.statusText;
    try {
      const body = await res.json();
      detail = typeof body.detail === "string" ? body.detail : JSON.stringify(body.detail);
    } catch {
      /* non-JSON error body */
    }
    const err = new Error(detail || `HTTP ${res.status}`);
    err.status = res.status;
    throw err;
  }
  return res.json();
}

export const api = {
  get: (path, params) => {
    if (HOSTED) return import("./hostedApi").then((m) => m.hostedGet(path, params));
    const qs = params
      ? "?" + new URLSearchParams(Object.entries(params).filter(([, v]) => v !== "" && v != null))
      : "";
    return request(path + qs);
  },
  patch: (path, body) => request(path, { method: "PATCH", body: JSON.stringify(body) }),
  post: (path, body) => request(path, { method: "POST", body: JSON.stringify(body ?? {}) }),
};

export function useApi(path, params, deps = []) {
  const [state, setState] = useState({ data: null, error: null, loading: true });
  const key = JSON.stringify(params ?? {});
  const load = useCallback(() => {
    if (!path) return;
    setState((s) => ({ ...s, loading: true }));
    api
      .get(path, params)
      .then((data) => setState({ data, error: null, loading: false }))
      .catch((error) => setState({ data: null, error, loading: false }));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [path, key, ...deps]);
  useEffect(load, [load]);
  return { ...state, reload: load };
}

export const fmt = {
  int: (n) => (n == null ? "-" : Number(n).toLocaleString()),
  compact: (n) =>
    n == null ? "-" : Intl.NumberFormat(undefined, { notation: "compact", maximumFractionDigits: 1 }).format(n),
  time: (iso) =>
    iso
      ? new Date(iso).toLocaleString(undefined, {
          month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", timeZone: "UTC",
        }) + " UTC"
      : "-",
  clock: (iso) =>
    iso ? new Date(iso).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit", timeZone: "UTC" }) : "",
  score: (x) => (x == null ? "-" : Number(x).toFixed(2)),
};

export const TYPE_LABEL = {
  hijack: "Prefix hijack",
  route_leak: "Route leak",
  bogon_path: "Private/reserved ASN",
  rpki_invalid: "RPKI invalid",
  outage: "Outage",
  flapping: "Flapping",
  collector_anomaly: "Collector-wide",
  ml_anomaly: "ML anomaly",
  stream_anomaly: "Stream anomaly",
};

export const SEVERITIES = ["critical", "high", "medium", "low"];
export const STATUSES = ["open", "investigating", "confirmed", "false_positive", "resolved"];
export const STATUS_LABEL = {
  open: "Open", investigating: "Investigating", confirmed: "Confirmed",
  false_positive: "False positive", resolved: "Resolved",
};
