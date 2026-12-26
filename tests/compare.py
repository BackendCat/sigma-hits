"""Compares the hits of this program with those of others, for the same rules and the same .evtx files.

    evtx --flat LOGS... | sigma-hits --windows --json RULES... > hits.jsonl 2> account.jsonl
    compare.py hits.jsonl account.jsonl FILE...
    compare.py --hayabusa hits.jsonl verbose.jsonl.gz

The second form compares raw Sigma rules against Hayabusa using the file path as well as the number and UTC second.
Use the same relative paths and Hayabusa's verbose JSON lines with ISO timestamps. Both inputs may be gzipped.

A FILE is what one of these wrote: `chainsaw hunt --jsonl`, `zircolite --evtx` or `evtx-sigma-checker`. The unit is a rule on a
record, known by its number and second. For each FILE it prints the rules that hit in only one of the two, with what became of them here.
"""

from collections import Counter, defaultdict
import json
import gzip
import re
import sys


def lines(path):
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt", encoding="utf8") as file:
        yield from map(json.loads, file)


def record(number, time):
    return str(number), time[:19].replace(" ", "T")


def hits(path):
    with open(path, encoding="utf8") as file:
        whole = file.read(1) == "["
    for hit in json.load(open(path, encoding="utf8")) if whole else lines(path):
        if "matches" in hit:  # Zircolite
            for event in hit["matches"]:
                yield hit["id"], *record(event["EventRecordID"], event["SystemTime"])
        elif "RuleId" in hit:  # evtx-sigma-checker
            values = [re.search(name + r": (\S+)", hit["Event"])[1] for name in ("EventRecordID", "TimeCreated_SystemTime")]
            yield hit["RuleId"], *record(*values)
        else:  # Chainsaw
            for document in hit.get("documents") or [hit["document"]]:
                system = document["data"]["Event"]["System"]
                yield hit["id"], *record(system["EventRecordID"], system["TimeCreated_attributes"]["SystemTime"])


def hayabusa(path):
    # Use Hayabusa 4.6.0 with raw Sigma files, -t jsonl -p verbose -O.
    # Match relative log paths across both tools. Converted rules use other IDs.
    for hit in lines(path):
        yield hit["RuleID"], hit["EvtxFile"], *record(hit["RecordID"], hit["Timestamp"])


if sys.argv[1:2] == ["--hayabusa"]:
    ours = {(h["id"], h["record"]["__file"], *record(h["record"]["EventRecordID"], h["record"]["TimeCreated_SystemTime"]))
            for h in lines(sys.argv[2])}
    theirs = set(hayabusa(sys.argv[3]))
    print(f"Both {len(ours & theirs)}, only here {len(ours - theirs)}, only Hayabusa {len(theirs - ours)}")
    for label, pairs in (("here", ours - theirs), ("Hayabusa", theirs - ours)):
        for rule, count in sorted(Counter(k[0] for k in pairs).items()):
            print(label, rule, count)
    sys.exit()


ours = {(hit["id"], *record(hit["record"]["EventRecordID"], hit["record"]["TimeCreated_SystemTime"])) for hit in lines(sys.argv[1])}
rules = {row["id"]: row for row in lines(sys.argv[2]) if row["kind"] == "rule"}
print(len(ours), "hits here")
for path in sys.argv[3:]:
    theirs = set(hits(path))
    print(f"\n{path}: {len(theirs)} hits, {len(ours & theirs)} of them here too")
    for title, only in (("only there", theirs - ours), ("only here", ours - theirs)):
        fates = defaultdict(Counter)
        for name, *_ in only:
            rule = rules.get(name, {"fate": "not a rule here", "title": name})
            fates[rule["fate"] + (": " + rule["reason"].split(" on ")[0] if "reason" in rule else "")][rule["title"]] += 1
        for fate, titles in fates.items():
            print(f"  {title}, {fate}: {sum(titles.values())} hits of {len(titles)} rules")
            for title_, count in titles.most_common(8):
                print(f"    {count:6}  {title_}")
