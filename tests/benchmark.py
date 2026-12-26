"""Time the whole pipe, including YAML, JSON and output validation."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time

COUNT = 1000
EVENTS = 1_000_000
ROOT = Path(__file__).resolve().parents[1]


def rule(i):
    probe = (f"EventID: {10000 + i}", f"Image|endswith: 'alt{i}.exe'",
             f"CommandLine|contains: 'mode{i} '", f"User: 'unit{i}'")[i % 4]
    return (f"title: Probe {i}\nid: example-{i}\nlogsource: {{product: test}}\n"
            f"detection:\n  s: {{{probe}}}\n  condition: s\n")


def line(i):
    return json.dumps(dict(EventID=10000 if i == 0 else 7, Image="viewer.exe",
                           CommandLine=f"viewer.exe sheet-{i} gray", User="sample")) + "\n"


def timed(folder):
    rules = Path(folder) / "probes.yml"
    rules.write_text("---\n".join(rule(i) for i in range(COUNT)))
    block = "".join(line(i) for i in range(10000)).encode()
    with tempfile.TemporaryFile(dir=folder) as output, tempfile.TemporaryFile(dir=folder) as errors:
        start = time.monotonic()
        with subprocess.Popen([ROOT / "sigma-check", rules], stdin=subprocess.PIPE,
                              stdout=output, stderr=errors) as run:
            for _ in range(EVENTS // 10000):
                run.stdin.write(block)
            run.stdin.close()
            status = run.wait()
        elapsed = time.monotonic() - start
        errors.seek(0)
        report = errors.read()
        print("seconds", round(elapsed, 3), "status", status, report.decode()[:500])
        assert status == 0
        summary = json.loads(report)
        assert summary["comparisons"] == COUNT * EVENTS and summary["hits"] == 100
        output.seek(0)
        hits = [json.loads(record) for record in output]
        assert [h["line"] for h in hits] == list(range(1, EVENTS, 10000))
        assert all(h["id"] == "example-0" for h in hits)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir=sys.argv[1]) as folder:
        timed(folder)
