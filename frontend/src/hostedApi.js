// Answers the dashboard's read requests from static files, for hosting without
// the Python backend (GitHub Pages). The files are written by
// src/storage/export_site.py; results match backend/routes/.

const RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

const cache = new Map();

async function readFile(name) {
  const res = await fetch(`${import.meta.env.BASE_URL}data/${name}.json.gz`);
  if (!res.ok) throw httpError(res.status, `Could not load ${name}`);
  const buf = await res.arrayBuffer();
  const head = new Uint8Array(buf, 0, Math.min(2, buf.byteLength));
  // Some servers decompress .gz files on the way; only unpack what is packed.
  if (head[0] !== 0x1f || head[1] !== 0x8b) return JSON.parse(new TextDecoder().decode(buf));
  const stream = new Blob([buf]).stream().pipeThrough(new DecompressionStream("gzip"));
  return new Response(stream).json();
}

function load(name) {
  if (!cache.has(name)) {
    const p = readFile(name);
    p.catch(() => cache.delete(name)); // let a failed download be retried
    cache.set(name, p);
  }
  return cache.get(name);
}

function httpError(status, message) {
  const err = new Error(message);
  err.status = status;
  return err;
}

const shardName = (dir, i) => `${dir}/${String(i).padStart(3, "0")}`;

// Same function as prefix_shard() in src/storage/export_site.py.
export function prefixShard(prefix, shards) {
  let h = 0;
  for (const ch of prefix) h = (h * 31 + ch.codePointAt(0)) % 65521;
  return h % shards;
}

let incidentList = null;
function loadIncidents() {
  incidentList ??= load("incidents")
    .then(({ columns, rows }) => rows.map((r) => Object.fromEntries(columns.map((c, i) => [c, r[i]]))))
    .catch((e) => {
      incidentList = null;
      throw e;
    });
  return incidentList;
}

const newestFirst = (a, b) => (a.start_time < b.start_time ? 1 : a.start_time > b.start_time ? -1 : 0);
const byScore = (a, b) => b.severity_score - a.severity_score; // the lookups sort by score only
const worstFirst = (a, b) => b.severity_score - a.severity_score || newestFirst(a, b);

async function listIncidents(p) {
  const q = (p.q || "").toLowerCase();
  const floor = p.min_severity ? RANK[p.min_severity] ?? 0 : null;
  const items = (await loadIncidents()).filter((i) =>
    (!p.type || i.incident_type === p.type)
    && (floor == null || RANK[i.severity] >= floor)
    && (!p.status || i.status === p.status)
    && (!p.source || i.source === p.source)
    && (!q || i.summary.toLowerCase().includes(q)
        || (i.prefixes || []).some((x) => x.toLowerCase().includes(q))));
  items.sort(p.sort === "time" ? newestFirst : worstFirst);
  const offset = Number(p.offset || 0);
  return { total: items.length, items: items.slice(offset, offset + Number(p.limit || 50)) };
}

async function getIncident(id) {
  const { shards } = await load("responses");
  const n = Number(id);
  const found = Number.isInteger(n) && n > 0
    ? (await load(shardName("detail", n % shards)))[String(n)] : null;
  if (!found) throw httpError(404, "Incident not found");
  return found;
}

async function prefixView(prefix) {
  const { shards } = await load("responses");
  const [shard, all] = await Promise.all([
    load(shardName("prefix", prefixShard(prefix, shards))), loadIncidents(),
  ]);
  const alerts = Object.hasOwn(shard, prefix) ? shard[prefix] : [];
  const ids = new Set(alerts.map((a) => a.incident_id));
  const incidents = all.filter((i) => ids.has(i.id) || (i.prefixes || []).includes(prefix)).sort(byScore);
  if (!alerts.length && !incidents.length) throw httpError(404, "No alerts or incidents for this prefix");
  return { prefix, origins_seen: [...new Set(alerts.flatMap((a) => a.origins || []))].sort(), incidents, alerts };
}

async function asView(asn) {
  const [all, prefixes] = await Promise.all([loadIncidents(), load("as_prefixes")]);
  return {
    asn,
    as_offender: all.filter((i) => i.offending_asn === asn).sort(byScore),
    involved: all.filter((i) => i.offending_asn && i.offending_asn !== asn && (i.asns || []).includes(asn))
      .sort(byScore).slice(0, 200),
    prefixes: Object.hasOwn(prefixes, asn) ? prefixes[asn] : [],
  };
}

export async function hostedGet(path, params = {}) {
  const given = Object.entries(params).filter(([, v]) => v !== "" && v != null);
  const qs = given.map(([k, v]) => `${k}=${v}`).sort().join("&");
  const { responses } = await load("responses");
  const key = qs ? `${path}?${qs}` : path;
  if (Object.hasOwn(responses, key)) return responses[key];

  if (path === "/api/incidents") return listIncidents(Object.fromEntries(given));
  let m = path.match(/^\/api\/incidents\/(.+)$/);
  if (m) return getIncident(m[1]);
  m = path.match(/^\/api\/prefixes\/(.+)$/);
  if (m) return prefixView(m[1]);
  m = path.match(/^\/api\/as\/(\d+)$/);
  if (m) return asView(m[1]);
  throw httpError(404, "Not available in the hosted version");
}
