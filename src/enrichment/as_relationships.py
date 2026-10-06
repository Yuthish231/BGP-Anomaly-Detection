"""
src/enrichment/as_relationships.py
==================================
Valley-free (Gao-Rexford) route-leak detection from CAIDA AS relationships.

Why this exists
---------------
RFC 7908 defines a route leak as the propagation of an announcement beyond
its intended scope — in practice, an AS re-exporting a route learned from a
provider or peer to another provider or peer. Such a path is not
"valley-free": walking it from origin to observer, it goes down (or across)
and then back up (or across again).

Nothing else in the pipeline can see this. RPKI is origin-only, and a leak
keeps the legitimate origin. ``new_as_edge_count`` is a statistical proxy
that also fires on every benign new peering. A valley-free check against
inferred business relationships names the exact AS that broke export policy.

Data
----
CAIDA serial-2 AS-relationship files, published monthly
(``YYYYMM01.as-rel2.txt.bz2``), lines ``<as1>|<as2>|<rel>|<source>`` where
rel = -1 means as1 is a provider of as2 and rel = 0 means they peer.
Like the RPKI validator, the file is date-matched: the month at or before
the data's date is used, so historical paths are judged against the
relationships that held at the time.

Caveats (state these in the dissertation)
-----------------------------------------
- Relationships are *inferred*; CAIDA reports ~95%+ accuracy on validated
  links, but each wrong inference can produce a false valley.
- Sibling ASes (same organisation) and partial-transit / hybrid
  relationships are not modelled and legitimately violate the rule.
- Links absent from the dataset are skipped, not guessed, and counted in
  ``unknown_links`` so their effect is measurable.

Usage
-----
    python -m src.enrichment.as_relationships --date 2026-08-03 \
        --input data/processed/updates.20260803.0000_clean.parquet
"""

from __future__ import annotations

import bz2
import sys
import argparse
import logging
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

import pandas as pd
import requests

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from src.config import DATA_EXTERNAL_DIR, DATA_PROCESSED_DIR, LOG_LEVEL

logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
)
logger = logging.getLogger(__name__)

CAIDA_BASE_URL = "https://publicdata.caida.org/datasets/as-relationships/serial-2"

# Edge direction as a route travels from sender to receiver.
UP = "up"        # customer -> provider
DOWN = "down"    # provider -> customer
FLAT = "flat"    # peer -> peer

# Private, documentation and reserved ASNs (RFC 5398, 6793, 6996, 7300, 7607).
# They must never appear in a path on the public Internet.
_BOGON_ASN_RANGES = (
    (0, 0),
    (23456, 23456),
    (64496, 131071),
    (4200000000, 4294967295),
)


def is_bogon_asn(asn: int) -> bool:
    return any(lo <= asn <= hi for lo, hi in _BOGON_ASN_RANGES)


def _parse_path(as_path: str) -> list[int]:
    """Tokenise an AS path and collapse prepending."""
    hops: list[int] = []
    for tok in str(as_path or "").split():
        try:
            asn = int(tok.strip("{}"))
        except ValueError:
            continue
        if not hops or hops[-1] != asn:
            hops.append(asn)
    return hops


@dataclass(frozen=True)
class PathVerdict:
    valley_free: bool | None      # None = no link in the path had a known relationship
    leak_asn: int | None          # AS that re-exported against policy
    leak_index: int | None        # its position in the de-prepended path (0 = observer side)
    unknown_links: int
    bogon_asn: int | None         # first private/reserved ASN found in the path
    annotation: tuple             # ((asn, edge_to_next_towards_origin), ...)


class ASRelationships:
    """Lookup of inferred AS business relationships with a valley-free checker."""

    def __init__(self, edges=(), skip_observer_link: bool = True):
        # _rel[(a, b)] = edge type for a route sent from a to b
        self._rel: dict[tuple[int, int], str] = {}
        # The final link, into the collector's peer, is a measurement feed:
        # many RIS/RouteViews peers receive full tables over arrangements
        # that look like peering to CAIDA. On real rrc00 data that one link
        # produced 72% of all violations, so it is excluded by default.
        self.skip_observer_link = skip_observer_link
        self.source: str | None = None
        self.as_of: str | None = None
        self._cache: dict[str, PathVerdict] = {}
        for a, b, rel in edges:
            self.add(a, b, rel)

    # ------------------------------------------------------------------
    # Construction
    # ------------------------------------------------------------------

    def add(self, as1: int, as2: int, rel: int) -> None:
        """Add one CAIDA-style relationship (rel -1: as1 provider of as2, 0: peers)."""
        as1, as2 = int(as1), int(as2)
        if rel == -1:
            self._rel[(as1, as2)] = DOWN
            self._rel[(as2, as1)] = UP
        elif rel == 0:
            self._rel[(as1, as2)] = FLAT
            self._rel[(as2, as1)] = FLAT

    @classmethod
    def from_file(cls, path: Path | str) -> "ASRelationships":
        path = Path(path)
        opener = bz2.open if path.suffix == ".bz2" else open
        inst = cls()
        with opener(path, "rt", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if not line or line[0] == "#":
                    continue
                parts = line.strip().split("|")
                if len(parts) < 3:
                    continue
                try:
                    inst.add(int(parts[0]), int(parts[1]), int(parts[2]))
                except ValueError:
                    continue
        inst.source = path.name
        logger.info("AS relationships loaded: %d directed links from %s", len(inst._rel), path.name)
        return inst

    @classmethod
    def for_date(cls, date: str | datetime, cache_dir: Path = DATA_EXTERNAL_DIR,
                 max_months_back: int = 3) -> "ASRelationships":
        """Load the CAIDA snapshot for the month of ``date`` (or the nearest earlier one)."""
        ts = pd.Timestamp(date)
        cache = Path(cache_dir) / "caida"
        cache.mkdir(parents=True, exist_ok=True)

        month = pd.Timestamp(year=ts.year, month=ts.month, day=1)
        for _ in range(max_months_back + 1):
            name = f"{month:%Y%m%d}.as-rel2.txt.bz2"
            local = cache / name
            if not local.exists():
                url = f"{CAIDA_BASE_URL}/{name}"
                try:
                    logger.info("Fetching AS relationships: %s", url)
                    resp = requests.get(url, timeout=180)
                    resp.raise_for_status()
                    local.write_bytes(resp.content)
                except Exception as exc:
                    logger.warning("No CAIDA snapshot %s (%s)", name, exc)
                    month = month - pd.DateOffset(months=1)
                    continue
            inst = cls.from_file(local)
            inst.as_of = f"{month:%Y-%m-%d}"
            return inst
        raise RuntimeError(f"No CAIDA AS-relationship snapshot found for {ts:%Y-%m}.")

    # ------------------------------------------------------------------
    # Lookup
    # ------------------------------------------------------------------

    def __len__(self) -> int:
        return len(self._rel)

    def edge(self, sender: int, receiver: int) -> str | None:
        return self._rel.get((sender, receiver))

    def check_path(self, as_path: str) -> PathVerdict:
        """
        Valley-free check of one AS path, memoised by path string.

        The path is written observer-first (``peer ... origin``), so it is
        walked in reverse — the direction the announcement travelled. A
        valid path is ``UP* FLAT? DOWN*``. Once the route has gone FLAT or
        DOWN, any further UP or FLAT edge is a violation, and the sender of
        that edge is the leaking AS.
        """
        hit = self._cache.get(as_path)
        if hit is not None:
            return hit

        hops = _parse_path(as_path)
        bogon = next((a for a in hops if is_bogon_asn(a)), None)

        travel = list(reversed(hops))          # origin -> observer
        descended = False
        leak_pos = None
        unknown = known = 0
        edges: list[str | None] = []
        last = len(travel) - 2
        for i in range(len(travel) - 1):
            e = self.edge(travel[i], travel[i + 1])
            edges.append(e)
            if self.skip_observer_link and i == last and i > 0:
                continue
            if e is None:
                unknown += 1
                continue
            known += 1
            if descended and e in (UP, FLAT) and leak_pos is None:
                leak_pos = i
            if e in (FLAT, DOWN):
                descended = True

        if leak_pos is not None:
            leak_asn = travel[leak_pos]
            leak_index = len(hops) - 1 - leak_pos
        else:
            leak_asn = leak_index = None

        # Annotate observer-first to match how paths are displayed.
        annotation = tuple(
            (travel[i], edges[i - 1] if i > 0 else None) for i in range(len(travel))
        )[::-1]

        verdict = PathVerdict(
            valley_free=None if known == 0 else leak_pos is None,
            leak_asn=leak_asn,
            leak_index=leak_index,
            unknown_links=unknown,
            bogon_asn=bogon,
            annotation=annotation,
        )
        if len(self._cache) < 2_000_000:
            self._cache[as_path] = verdict
        return verdict

    def annotate_paths(self, paths) -> pd.DataFrame:
        """Verdicts for a collection of distinct AS-path strings, as a frame."""
        rows = []
        for p in paths:
            v = self.check_path(p)
            rows.append({
                "as_path": p,
                "valley_free": v.valley_free,
                "leak_asn": v.leak_asn,
                "unknown_links": v.unknown_links,
                "bogon_asn": v.bogon_asn,
            })
        df = pd.DataFrame(rows, columns=["as_path", "valley_free", "leak_asn",
                                         "unknown_links", "bogon_asn"])
        df["leak_asn"] = df["leak_asn"].astype("Int64")
        df["bogon_asn"] = df["bogon_asn"].astype("Int64")
        df["valley_free"] = df["valley_free"].astype("boolean")
        return df

    def annotate_dataframe(self, df: pd.DataFrame) -> pd.DataFrame:
        """Add valley_free / leak_asn / unknown_links / bogon_asn to a record frame."""
        paths = df.loc[df["update_type"] == "A", "as_path"].dropna().unique()
        verdicts = self.annotate_paths(paths)
        out = df.merge(verdicts, on="as_path", how="left")
        n_leak = int((out["valley_free"] == False).sum())  # noqa: E712
        logger.info("Valley-free check: %d distinct paths, %d records with a violation",
                    len(paths), n_leak)
        return out


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main() -> None:
    ap = argparse.ArgumentParser(prog="python -m src.enrichment.as_relationships",
                                 description="Valley-free route-leak annotation.")
    ap.add_argument("--input", required=True, help="Cleaned record Parquet file.")
    ap.add_argument("--date", default=None, help="Date for the CAIDA snapshot (default: data date).")
    ap.add_argument("--output", default=None)
    args = ap.parse_args()

    df = pd.read_parquet(args.input)
    date = args.date or pd.Timestamp(df["timestamp"].min()).strftime("%Y-%m-%d")
    rels = ASRelationships.for_date(date)
    out = rels.annotate_dataframe(df)

    dest = Path(args.output) if args.output else \
        DATA_PROCESSED_DIR / f"{Path(args.input).stem}_asrel.parquet"
    out.to_parquet(dest, index=False)

    ann = out[out["update_type"] == "A"]
    print(f"\n  CAIDA snapshot  : {rels.as_of} ({len(rels):,} directed links)")
    print(f"  Announcements   : {len(ann):,}")
    print(f"  valley-free     : {int((ann['valley_free'] == True).sum()):,}")   # noqa: E712
    print(f"  violations      : {int((ann['valley_free'] == False).sum()):,}")  # noqa: E712
    print(f"  undetermined    : {int(ann['valley_free'].isna().sum()):,}")
    print(f"  bogon ASN paths : {int(ann['bogon_asn'].notna().sum()):,}")
    top = ann["leak_asn"].value_counts().head(10)
    if len(top):
        print("  Top leaking ASes:")
        for asn, n in top.items():
            print(f"    AS{asn:<10} {n:,}")
    print(f"  Written         : {dest}")


if __name__ == "__main__":
    main()
