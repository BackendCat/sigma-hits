"""Check the v0.18.0 Windows reference, EVTX span account and end-to-end hits."""

from collections import Counter
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def rows(path):
    with open(path, "rb") as stream:
        return list(map(json.loads, stream))


def check():
    refs = {str(r["record_id"]): r for r in rows("types.evtx.jsonl")}
    assert len(refs) == 140
    assert [k for k, r in refs.items() if "render_error" in r] == ["132", "133"]
    spans = [s for s in rows("bridge.account") if s["kind"] in ("record", "unreadable")]
    assert [s["id"] for s in spans] == list(refs)
    flat = rows("flat")
    assert len(flat) == 108
    for s, event in zip((s for s in spans if s["kind"] == "record"), flat, strict=True):
        key = s["id"]
        assert (event["__id"], event["__offset"], event["__file"]) == (key, s["start"], s["file"])
        if "xml" in refs[key]:
            xml = refs[key]["xml"]
            assert event["EventID"] == int(re.search(r"<EventID>([0-9]+)</EventID>", xml)[1])
            assert event["EventRecordID"] == re.search(r"<EventRecordID>([0-9]+)</EventRecordID>", xml)[1]
            assert event["Provider_Name"] == re.search(r"<Provider Name='([^']+)'", xml)[1]
    expected = [k for k, r in refs.items() if "<EventID>7</EventID>" in r.get("xml", "")]
    hits = rows("bridge.hits")
    assert [h["record"]["__id"] for h in hits] == expected == list(map(str, range(39, 53)))
    assert all(h["record"] == flat[h["line"] - 1] and h["id"] == "example" for h in hits)
    refusal, summary = rows("bridge.summary")
    assert refusal["occurrence"] == 2 and "new" in refusal["reason"]
    assert summary["hits"] == len(hits) and summary["records"] == len(flat)
    print("reference", len(refs), "projected", len(flat), "hits", len(hits))
    print(Counter(s["reason"] for s in spans if s["kind"] == "unreadable"))


def coverage(paths):
    with open("flat", "rb") as stream:
        result = subprocess.run([ROOT / "sigma-check", *paths], stdin=stream,
                                capture_output=True, timeout=90)
    assert result.returncode == 1
    errors = list(map(json.loads, result.stderr.splitlines()))
    summary = errors.pop()
    hits = {h["occurrence"] for h in map(json.loads, result.stdout.splitlines())}
    fields = set().union(*rows("flat"))
    absent = set()
    for row in errors:
        if row["kind"] == "fields_absent":
            assert row["fields"] and fields.isdisjoint(row["fields"])
            absent.add(row["occurrence"])
    assert summary["fields_absent"] == len(absent)
    print(summary)
    print("distinct hits", len(hits), "absent with no hit", len(absent - hits))


if __name__ == "__main__":
    check()
    if len(sys.argv) > 1:
        coverage(sys.argv[1:])
