"""
src/labeling/rpki.py
=====================
RPKI Route Origin Validation

What this gives the project
---------------------------
An objective, per-announcement verdict that no model in this pipeline had
any hand in producing. RPKI (RFC 6480) lets a prefix holder publish a
cryptographically signed Route Origin Authorisation (ROA) stating: "AS N is
authorised to originate this prefix, at up to this prefix length". Comparing
an observed announcement against the ROA set yields one of three states
(RFC 6811):

  VALID      A ROA covers the prefix, the origin AS matches, and the
             announced length is within maxLength.
  INVALID    A covering ROA exists, but the origin AS is wrong OR the
             announcement is more specific than maxLength allows.
             Somebody is originating a prefix they are not authorised for.
  NOT-FOUND  No ROA covers the prefix. Says nothing either way; roughly
             half the routing table is still unsigned.

Why this matters here
---------------------
The project plan defers supervised learning indefinitely on the grounds
that labels do not exist. RPKI weakens that constraint substantially:

  1. It is a LABEL PROXY. RPKI-invalid announcements are the closest thing
     to a dense, per-record hijack signal that is freely available. It lets
     Random Forest / XGBoost be trained and compared honestly, which the
     plan otherwise defers forever.

  2. It is a FEATURE. ``invalid_announcement_count`` per window is a strong
     input in its own right, and unlike the learned features it is
     externally verifiable.

  3. It is INDEPENDENT. Because it comes from signed RIR data rather than
     from the model's own output, using it to score the detector is not
     circular — unlike pseudo-labelling with Isolation Forest predictions,
     which the original plan floated and which can only ever measure how
     well one model reproduces another.

HONEST LIMITATIONS — these belong in the dissertation
------------------------------------------------------
RPKI-invalid IS NOT THE SAME AS "hijack". Treating it that way would be a
serious methodological error. Specifically:

  - MOST INVALIDS ARE MISTAKES, NOT ATTACKS. The dominant causes are stale
    ROAs after a renumbering, and maxLength set too tightly so the operator's
    own legitimate more-specifics are flagged. Published measurement work
    consistently finds benign misconfiguration to be the large majority of
    invalids.
  - COVERAGE IS PARTIAL. A large share of the routing table has no ROA at
    all, so NOT-FOUND dominates and a genuine hijack of unsigned space is
    invisible to this check. Recall measured against RPKI is therefore a
    LOWER BOUND on true recall.
  - IT IS ORIGIN-ONLY. RPKI validates who originates a prefix, not the path
    taken to reach it. Route leaks (Google/MainOne 2018 being the canonical
    case) keep a legitimate origin AS and are RPKI-VALID throughout. Any
    claim about leak detection must not be evidenced with RPKI.

The correct framing: RPKI-invalid is a NOISY POSITIVE LABEL with high
precision on "unauthorised origin" and poor recall on "hijack". Report it
as such, and triangulate with the incident catalogue and synthetic
injection rather than resting the evaluation on it alone.

Data sources
------------
Historical (preferred, and what makes past incidents evaluable):
    https://ftp.ripe.net/rpki/<ta>/YYYY/MM/DD/roas.csv.xz
  RIPE NCC archives a daily validated ROA dump per trust anchor, going
  back to 2011. Fetching the dump for the SAME DAY as the BGP data is
  essential — validating 2018 announcements against today's ROAs would be
  an anachronism, since the ROA set changes continuously.

Live (for the real-time pipeline):
    https://rpki.cloudflare.com/rpki.json
  rpki-client output covering all five RIRs, refreshed continuously.

Implementation
--------------
Validation is a longest-prefix-match problem. Rather than testing every
announcement against every ROA (O(n*m), hopeless at 350k ROAs x millions of
announcements), ROAs are indexed into a dict keyed by the prefix's network
address at each possible covering length. Lookup then walks from the most
specific length down to /0, which is at most 32 (or 128) dict probes per
announcement and is independent of how many ROAs exist.

Usage
-----
    from src.labeling.rpki import RPKIValidator

    v = RPKIValidator.for_date("2026-08-03")
    v.validate("1.178.112.0/24", 12975)          # -> "valid"
    df = v.validate_dataframe(records_df)        # adds an rpki_status column

From the command line:
    python -m src.labeling.rpki --date 2026-08-03
"""

import sys
import lzma
import json
import logging
import argparse
import ipaddress
from pathlib import Path
from datetime import datetime, timezone

import pandas as pd
import requests

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from src.config import DATA_EXTERNAL_DIR, RPKI_VRP_URL, LOG_LEVEL

logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
)
logger = logging.getLogger(__name__)

RIPE_RPKI_ARCHIVE = "https://ftp.ripe.net/rpki"

# The five RIR trust anchors. All are fetched and unioned: a prefix is
# validated against the global ROA set, not the set of whichever registry
# happens to hold it.
TRUST_ANCHORS = [
    "afrinic.tal",
    "apnic.tal",
    "arin.tal",
    "lacnic.tal",
    "ripencc.tal",
]

# RFC 6811 validation states
VALID = "valid"
INVALID = "invalid"
NOT_FOUND = "not-found"
UNKNOWN = "unknown"          # No ROA set loaded; distinct from not-found.

# Why an announcement was judged invalid — worth keeping separate, because
# the two causes have very different base rates of malice.
INVALID_ORIGIN = "invalid-origin"       # Wrong AS. The hijack-shaped case.
INVALID_LENGTH = "invalid-length"       # Too specific. Usually maxLength misconfig.


class RPKIValidator:
    """
    Route Origin Validation against a set of Validated ROA Payloads.

    Parameters
    ----------
    vrps : Iterable of (prefix_str, asn_int, max_length_int) tuples.

    Notes
    -----
    Build with :meth:`for_date` (historical, date-matched) or
    :meth:`from_live` (current), rather than constructing directly.
    """

    def __init__(self, vrps):
        # index[(family, length, network_int)] -> list[(asn, max_length)]
        self._index: dict[tuple[int, int, int], list[tuple[int, int]]] = {}
        self._count = 0
        self.source: str | None = None
        self.as_of: str | None = None
        for prefix, asn, max_len in vrps:
            self._add(prefix, asn, max_len)
        logger.info("RPKI validator ready: %d ROA payloads indexed.", self._count)

    # ------------------------------------------------------------------
    # Construction
    # ------------------------------------------------------------------

    @classmethod
    def for_date(
        cls,
        date: str | datetime,
        trust_anchors: list[str] | None = None,
        cache_dir: Path = DATA_EXTERNAL_DIR,
    ) -> "RPKIValidator":
        """
        Build a validator from the RIPE daily archive for a specific date.

        Use this for anything historical. Validating an announcement from
        2018 against the ROA set as it stands today would produce a verdict
        that no router could have reached at the time, and any "detection"
        built on it would be an artefact of hindsight.
        """
        if isinstance(date, str):
            date = pd.Timestamp(date).to_pydatetime()
        date_path = date.strftime("%Y/%m/%d")
        tas = trust_anchors or TRUST_ANCHORS

        cache_dir = Path(cache_dir) / "rpki" / date.strftime("%Y-%m-%d")
        cache_dir.mkdir(parents=True, exist_ok=True)

        vrps: list[tuple[str, int, int]] = []
        fetched: list[str] = []
        for ta in tas:
            local = cache_dir / f"{ta}.roas.csv.xz"
            if not local.exists():
                url = f"{RIPE_RPKI_ARCHIVE}/{ta}/{date_path}/roas.csv.xz"
                try:
                    logger.info("Fetching ROAs: %s", url)
                    resp = requests.get(url, timeout=180)
                    resp.raise_for_status()
                    local.write_bytes(resp.content)
                except requests.HTTPError as exc:
                    # Not every TA has a dump for every day, especially in
                    # the early years. Skip and note it rather than aborting.
                    logger.warning("No ROA archive for %s on %s (%s)", ta, date_path, exc)
                    continue
                except Exception as exc:
                    logger.warning("Failed to fetch %s: %s", url, exc)
                    continue
            vrps.extend(cls._parse_roas_csv(local))
            fetched.append(ta)

        if not vrps:
            raise RuntimeError(
                f"No ROA data could be loaded for {date_path}. "
                "RIPE's archive starts in 2011; earlier dates have no RPKI "
                "coverage at all, and RPKI deployment before ~2015 is too "
                "sparse to be useful as a label source."
            )

        v = cls(vrps)
        v.source = f"ripe-archive:{','.join(fetched)}"
        v.as_of = date.strftime("%Y-%m-%d")
        return v

    @classmethod
    def from_live(cls, url: str = RPKI_VRP_URL, cache_dir: Path = DATA_EXTERNAL_DIR) -> "RPKIValidator":
        """
        Build a validator from the current global VRP set (rpki-client JSON).

        Appropriate for the real-time pipeline. Not appropriate for
        validating historical data — see :meth:`for_date`.
        """
        cache_dir = Path(cache_dir) / "rpki"
        cache_dir.mkdir(parents=True, exist_ok=True)
        today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        local = cache_dir / f"live-{today}.json"

        if not local.exists():
            logger.info("Fetching live VRP set: %s", url)
            resp = requests.get(url, timeout=180)
            resp.raise_for_status()
            local.write_bytes(resp.content)

        payload = json.loads(local.read_text(encoding="utf-8"))
        roas = payload.get("roas", [])
        vrps = []
        for r in roas:
            try:
                asn = int(str(r["asn"]).upper().replace("AS", ""))
                prefix = r["prefix"]
                max_len = int(r.get("maxLength") or prefix.split("/")[1])
                vrps.append((prefix, asn, max_len))
            except (KeyError, ValueError, IndexError):
                continue

        v = cls(vrps)
        v.source = url
        v.as_of = payload.get("metadata", {}).get("buildtime", today)
        return v

    @staticmethod
    def _parse_roas_csv(path: Path) -> list[tuple[str, int, int]]:
        """Parse a RIPE roas.csv.xz dump into VRP tuples."""
        with lzma.open(path, "rt", encoding="utf-8", errors="replace") as fh:
            df = pd.read_csv(fh)

        col = {c.lower().strip(): c for c in df.columns}
        asn_col = col.get("asn")
        pfx_col = col.get("ip prefix") or col.get("prefix")
        max_col = col.get("max length") or col.get("maxlength")
        if not (asn_col and pfx_col):
            logger.warning("Unexpected ROA CSV columns in %s: %s", path.name, list(df.columns))
            return []

        out: list[tuple[str, int, int]] = []
        for asn, prefix, max_len in zip(
            df[asn_col].astype(str),
            df[pfx_col].astype(str),
            (df[max_col] if max_col else pd.Series([None] * len(df))),
        ):
            try:
                asn_i = int(asn.upper().replace("AS", "").strip())
                plen = int(prefix.split("/")[1])
                max_i = int(max_len) if pd.notna(max_len) else plen
                out.append((prefix.strip(), asn_i, max_i))
            except (ValueError, IndexError):
                continue
        return out

    # ------------------------------------------------------------------
    # Indexing and lookup
    # ------------------------------------------------------------------

    def _add(self, prefix: str, asn: int, max_length: int) -> None:
        try:
            net = ipaddress.ip_network(prefix, strict=False)
        except ValueError:
            return
        key = (net.version, net.prefixlen, int(net.network_address))
        self._index.setdefault(key, []).append((asn, max_length))
        self._count += 1

    def validate(self, prefix: str, origin_as: int | str | None) -> str:
        """
        Return the RFC 6811 validation state for one announcement.

        Returns "valid", "invalid" or "not-found".
        """
        state, _ = self.validate_detailed(prefix, origin_as)
        return state

    def validate_detailed(
        self,
        prefix: str,
        origin_as: int | str | None,
    ) -> tuple[str, str | None]:
        """
        Validate, and also report WHY when the result is invalid.

        Returns (state, reason) where reason is INVALID_ORIGIN,
        INVALID_LENGTH or None. Separating the two matters: a wrong origin
        AS is the hijack-shaped failure, whereas an over-tight maxLength is
        an operator's own more-specific tripping their own ROA and is
        overwhelmingly benign. Collapsing both into one "invalid" bucket
        would inflate the apparent hijack rate.
        """
        try:
            net = ipaddress.ip_network(prefix, strict=False)
        except (ValueError, TypeError):
            return NOT_FOUND, None

        try:
            asn = int(str(origin_as).upper().replace("AS", "").strip())
        except (ValueError, AttributeError, TypeError):
            asn = None

        version = net.version
        announced_len = net.prefixlen
        addr = int(net.network_address)

        covered = False
        length_ok_but_wrong_asn = False

        # Longest-prefix-match: walk from the announced length up to /0,
        # masking the address to each candidate length.
        for plen in range(announced_len, -1, -1):
            bits = 32 if version == 4 else 128
            masked = addr & (((1 << plen) - 1) << (bits - plen)) if plen else 0
            entries = self._index.get((version, plen, masked))
            if not entries:
                continue
            covered = True
            for roa_asn, max_len in entries:
                if announced_len <= max_len:
                    if asn is not None and roa_asn == asn:
                        return VALID, None
                    length_ok_but_wrong_asn = True

        if not covered:
            return NOT_FOUND, None
        # A covering ROA exists but nothing authorised this announcement.
        return INVALID, INVALID_ORIGIN if length_ok_but_wrong_asn else INVALID_LENGTH

    # ------------------------------------------------------------------
    # DataFrame interface
    # ------------------------------------------------------------------

    def validate_dataframe(
        self,
        df: pd.DataFrame,
        prefix_col: str = "prefix",
        origin_col: str = "origin_as",
    ) -> pd.DataFrame:
        """
        Add ``rpki_status`` and ``rpki_reason`` columns to a record frame.

        Withdrawals carry no origin AS and are left as UNKNOWN rather than
        being scored — a withdrawal cannot be origin-invalid.

        Validation is memoised over DISTINCT (prefix, origin) pairs. A
        5-minute rrc00 file has ~400k records but only tens of thousands of
        distinct pairs, so this is roughly a 10x saving.
        """
        out = df.copy()
        if prefix_col not in out.columns:
            raise ValueError(f"Missing column: {prefix_col}")

        is_ann = (
            out["update_type"] == "A"
            if "update_type" in out.columns
            else pd.Series(True, index=out.index)
        )
        pairs = (
            out.loc[is_ann, [prefix_col, origin_col]]
            .drop_duplicates()
            .itertuples(index=False, name=None)
        )
        cache = {pair: self.validate_detailed(pair[0], pair[1]) for pair in pairs}

        keys = list(zip(out[prefix_col], out[origin_col]))
        out["rpki_status"] = [
            cache.get(k, (UNKNOWN, None))[0] if ann else UNKNOWN
            for k, ann in zip(keys, is_ann)
        ]
        out["rpki_reason"] = [
            cache.get(k, (UNKNOWN, None))[1] if ann else None
            for k, ann in zip(keys, is_ann)
        ]

        counts = out["rpki_status"].value_counts().to_dict()
        logger.info("RPKI validation: %s", counts)
        return out

    def summary(self) -> dict:
        return {
            "roa_payloads": self._count,
            "index_entries": len(self._index),
            "source": self.source,
            "as_of": self.as_of,
        }


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def main() -> None:
    ap = argparse.ArgumentParser(
        prog="python -m src.labeling.rpki",
        description="Validate parsed BGP announcements against RPKI ROAs.",
    )
    ap.add_argument("--date", default=None,
                    help="Use the RIPE ROA archive for this date (YYYY-MM-DD). "
                         "Omit to use the live global VRP set.")
    ap.add_argument("--input", default=None,
                    help="Parquet file of cleaned records to validate.")
    ap.add_argument("--output", default=None,
                    help="Where to write the validated records.")
    args = ap.parse_args()

    print("\n" + "=" * 66)
    print("  RPKI Route Origin Validation")
    print("=" * 66)

    validator = (
        RPKIValidator.for_date(args.date) if args.date else RPKIValidator.from_live()
    )
    for k, v in validator.summary().items():
        print(f"  {k:<16}: {v}")

    if not args.input:
        # Self-check on hand-picked cases so the CLI is useful without data.
        print("\n  Spot checks:")
        for prefix, asn in [("1.178.112.0/24", 12975), ("1.178.112.0/24", 64496),
                            ("192.0.2.0/24", 65000)]:
            state, reason = validator.validate_detailed(prefix, asn)
            print(f"    {prefix:<20} AS{asn:<8} -> {state}{' (' + reason + ')' if reason else ''}")
        print("\n  Pass --input <parquet> to validate a dataset.")
        print("=" * 66)
        return

    df = pd.read_parquet(args.input)
    validated = validator.validate_dataframe(df)

    counts = validated["rpki_status"].value_counts()
    ann = int((validated["update_type"] == "A").sum()) if "update_type" in validated else len(validated)
    print(f"\n  Records          : {len(validated):,}")
    print(f"  Announcements    : {ann:,}")
    for state in (VALID, INVALID, NOT_FOUND):
        n = int(counts.get(state, 0))
        print(f"  {state:<16} : {n:,} ({100 * n / max(ann, 1):.2f}% of announcements)")

    inv = validated[validated["rpki_status"] == INVALID]
    if not inv.empty:
        print("\n  Invalid by reason:")
        for reason, n in inv["rpki_reason"].value_counts().items():
            print(f"    {reason:<16}: {n:,}")
        print("\n  Top invalid (prefix, origin) pairs:")
        top = inv.groupby(["prefix", "origin_as"]).size().nlargest(10)
        for (prefix, origin), n in top.items():
            print(f"    {prefix:<24} AS{origin:<10} {n:,} announcements")
        print("\n  REMINDER: most RPKI-invalid announcements are stale ROAs or")
        print("  maxLength misconfiguration, NOT hijacks. Treat as a noisy")
        print("  positive label, never as confirmed malicious activity.")

    out_path = args.output or str(Path(args.input).with_name(
        Path(args.input).stem + "_rpki.parquet"))
    validated.to_parquet(out_path, index=False, compression="snappy")
    print(f"\n  [OK] Written : {out_path}")
    print("=" * 66)


if __name__ == "__main__":
    main()
