"""The static export must hold the same answers as the API it replaces."""

import gzip
import json

from src.storage.db import get_sessionmaker
from src.storage.export_site import SHARDS, export, prefix_shard, without_folders
from tests.test_api import client  # noqa: F401  (fixture)


def _read(path):
    return json.loads(gzip.decompress(path.read_bytes()))


def test_export_matches_api(client, tmp_path):  # noqa: F811
    out = tmp_path / "data"
    with get_sessionmaker(client.db_url)() as db:
        summary = export(out, db)
    assert summary["incidents"] == 2 and summary["alerts"] == 4

    saved = _read(out / "responses.json.gz")
    assert saved["shards"] == SHARDS
    for path, answer in saved["responses"].items():
        assert answer == without_folders(client.get(path).json()), path

    listed = _read(out / "incidents.json.gz")
    items = [dict(zip(listed["columns"], r)) for r in listed["rows"]]
    api_items = {i["id"]: i for i in client.get("/api/incidents").json()["items"]}
    assert len(items) == len(api_items)
    for item in items:
        api = api_items[item["id"]]
        assert item == {k: api[k] for k in item}
        detail = _read(out / "detail" / f"{item['id'] % SHARDS:03d}.json.gz")[str(item["id"])]
        assert detail == client.get(f"/api/incidents/{item['id']}").json()

    prefix = "192.0.2.0/24"
    alerts = _read(out / "prefix" / f"{prefix_shard(prefix):03d}.json.gz")[prefix]
    api_alerts = client.get(f"/api/prefixes/{prefix}").json()["alerts"]
    assert alerts == [{k: a[k] for k in alerts[0]} for a in api_alerts]
    assert _read(out / "as_prefixes.json.gz")["2"] == client.get("/api/as/2").json()["prefixes"]


def test_local_folders_are_cut():
    assert without_folders({"a": ["C:\\Users\\me\\x.parquet", "AS1: note"]}) == {"a": ["x.parquet", "AS1: note"]}


def test_analyst_notes_stay_private_and_other_files_survive(client, tmp_path):  # noqa: F811
    hid = client.get("/api/incidents", params={"type": "hijack"}).json()["items"][0]["id"]
    client.patch(f"/api/incidents/{hid}", json={"status": "confirmed", "analyst_note": "private words"})
    out = tmp_path / "data"
    out.mkdir()
    (out / "keep.txt").write_text("mine")
    with get_sessionmaker(client.db_url)() as db:
        export(out, db)
    text = "".join(gzip.decompress(p.read_bytes()).decode() for p in out.rglob("*.gz"))
    assert "private words" not in text and '"status":"confirmed"' in text
    assert (out / "keep.txt").read_text() == "mine"
