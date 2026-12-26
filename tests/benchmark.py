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


def rule(i, wild):
    probe = (f"EventID: {10000 + i}", f"Image|endswith: 'alt{i}.exe'",
             f"CommandLine|contains: 'mode{i} '", f"User: 'unit{i}'")[i % 4]
    if wild and i % 50 == 0:
        probe = f"CommandLine: 'v?ewer.*-{i} gray'"
    return (f"title: Probe {i}\nid: example-{i}\nlogsource: {{product: test}}\n"
            f"detection:\n  s: {{{probe}}}\n  condition: s\n")


def line(i):
    return json.dumps(dict(EventID=10000 if i == 0 else 7, Image="viewer.exe",
                           CommandLine=f"viewer.exe sheet-{i} gray", User="sample")) + "\n"


def timed(folder, wild):
    rules = Path(folder) / "probes.yml"
    rules.write_text("---\n".join(rule(i, wild) for i in range(COUNT)))
    block = "".join(line(i) for i in range(10000)).encode()
    with tempfile.TemporaryFile(dir=folder) as output, tempfile.TemporaryFile(dir=folder) as errors:
        start = time.monotonic()
        with subprocess.Popen([command, rules], stdin=subprocess.PIPE,
                              stdout=output, stderr=errors) as run:
            for _ in range(EVENTS // 10000):
                run.stdin.write(block)
            run.stdin.close()
            status = run.wait()
        elapsed = time.monotonic() - start
        errors.seek(0)
        report = errors.read()
        print("wild" if wild else "simple", "seconds", round(elapsed, 3), "status", status, report.decode()[:500])
        assert status == 0
        summary = json.loads(report)
        expected = [(start + i + 1, f"example-{i}") for start in range(0, EVENTS, 10000)
                    for i in (range(0, COUNT, 50) if wild else [0])]
        assert summary["comparisons"] == COUNT * EVENTS and summary["hits"] == len(expected)
        output.seek(0)
        hits = [json.loads(record) for record in output]
        assert [(h["line"], h["id"]) for h in hits] == expected


if __name__ == "__main__":
    command = Path(sys.argv[2]) if len(sys.argv) > 2 else ROOT / "sigma-check"
    with tempfile.TemporaryDirectory(dir=sys.argv[1]) as folder:
        timed(folder, False)
        timed(folder, True)
