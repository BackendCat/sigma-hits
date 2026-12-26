"""Explain the change from a previous Python reader on the same generated input."""

from collections import Counter
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from before.adapter.command import Book as Previous
from differential import Book, ROOT, events, expected


def compare(paths, sample):
    old = Previous()
    old.load(paths)
    new = Book()
    new.load(paths)
    rejected = {r["occurrence"] for r in new.refused}
    previous = {r["occurrence"]: r for r in old.refused}
    assert rejected <= previous.keys()
    changes = {i: previous[i]["reason"].split("'")[1] for i in previous.keys() - rejected}
    print("new admissions", Counter(changes.values()))
    fields = sorted({v.name for v in new.projection.slots})
    with tempfile.TemporaryFile() as lines:
        if sample:
            lines.writelines(Path(sample).read_bytes().splitlines(keepends=True))
        else:
            lines.writelines(events(fields))
        lines.seek(0)
        with subprocess.Popen([ROOT / "sigma-check", *paths], stdin=lines,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as run:
            stream = open(sample, "rb") if sample else events(fields)
            baseline = expected(old, stream)
            extra = Counter()
            shared = 0
            for hit in map(json.loads, run.stdout):
                occurrence = hit["occurrence"]
                if occurrence in changes:
                    extra[changes[occurrence]] += 1
                else:
                    assert hit == next(baseline), occurrence
                    shared += 1
            assert run.wait(timeout=30) == 1
            assert next(baseline, None) is None
            stream.close()
    print("unchanged hits", shared, "additional hits", extra)


if __name__ == "__main__":
    compare(list(map(Path, sys.argv[1:])), os.getenv("SAMPLE"))
