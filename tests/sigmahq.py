"""SigmaHQ keeps a real log for many of its rules, with the number of records that the rule has to hit. This runs all of them.

Usage: sigmahq.py SIGMA EVTX, where SIGMA is a checkout of github.com/SigmaHQ/sigma, and EVTX the program that reads the logs.
Every rule has to hit as often as they say. Then the same with all rules at once.
"""

import collections
import json
import os
import pathlib
import re
import subprocess
import sys

PROGRAM = os.environ.get("SIGMA_HITS", "bazel-bin/cli/sigma_hits")


def run(rules, lines):
    done = subprocess.run([PROGRAM, "--windows", "--json", *rules], input=lines, capture_output=True)
    hits = collections.defaultdict(list)
    for hit in map(json.loads, done.stdout.splitlines()):
        hits[hit["source"]].append(hit["line"])
    account = [json.loads(line) for line in done.stderr.splitlines()]
    assert account[-1]["kind"] == "summary" and account[-1]["complete"], account[:1]
    return done.returncode, hits, account


def main(sigma, evtx):
    by_id = {}
    for path in sorted(sigma.glob("rules*/**/*.yml")):
        if found := re.search(r"^id: *(\S+)", path.read_text(), re.MULTILINE):
            by_id[found[1]] = path

    counts = collections.Counter()
    wrong = []
    events = []
    wanted_hits = []
    offset = 0
    for info in sorted(sigma.glob("regression_data/**/info.yml")):
        text = info.read_text()
        rule = by_id.get(re.search(r"rule_metadata:\s*- id: *(\S+)", text)[1])
        for kind, wanted, name in re.findall(r"type: (\S+)\n(?:\s+provider:.*\n)?\s+match_count: (\d+)\n\s+path: (.*)", text):
            if kind != "evtx" or rule is None:
                counts["not for this program"] += 1
                continue
            lines = subprocess.run([evtx, "--flat", sigma / name.strip()], capture_output=True).stdout
            events.append(lines)
            status, hits, account = run([rule], lines)
            fate = account[0]
            numbers = hits[str(rule)]
            stop = offset + lines.count(b"\n")
            if len(numbers) == int(wanted) and status == 0:
                counts["as they say"] += 1
                wanted_hits.append((str(rule), offset, stop, numbers))
            else:
                wrong.append((str(rule), wanted, len(numbers), status, fate))
            offset = stop

    status, hits, account = run(sorted(sigma.glob("rules*")), b"".join(events))
    assert status == 1 and account[-1]["end_lines"] == len(events), account[-1]
    # A rule may also hit records from another example. Compare just its own input.
    for rule, start, stop, wanted in wanted_hits:
        got = [n - start for n in hits[rule] if start < n <= stop]
        if got != wanted:
            wrong.append((rule, "with all rules", wanted, got))
    print(dict(counts), f"{sum(map(len, hits.values()))} hits with all rules")
    for fault in wrong:
        print("WRONG", *fault)
    if wrong or counts["as they say"] < 400:
        sys.exit(1)


main(pathlib.Path(sys.argv[1]), sys.argv[2])
