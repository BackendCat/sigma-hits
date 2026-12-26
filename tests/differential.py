"""Check every admission and ordered hit against the Python adapter and checked worker."""

from array import array
from collections import Counter
import json
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile

from adapter.command import Book, parse
from adapter.stream import judge, worker

ROOT = Path(__file__).resolve().parents[1]
COUNT = 100_000


def events(names):
    rng = random.Random(2612)
    strings = ["", "alpha", "X", "a#b", "a\\b", "a*b", "a?b", "\n",
               "\u00df", "\u1e9e", "\u2014", "\U00010001", "0x10", "012", "1e3",
               "test.exe", "host", "test.log", "system", "a/b", "2026-12-26"]
    choices = [None, False, True, 0, 1, -1, 2**80, *strings]
    for i in range(COUNT):
        record = {"__id": str(i), "EventID": i % 65536, "Image": rng.choice(strings),
                  "User": rng.choice(choices), "DestinationIp": rng.choice(["127.0.0.1", "192.0.2.1", "::1"])}
        for _ in range(3):
            record[rng.choice(names)] = rng.choice(choices)
        yield json.dumps(record, ensure_ascii=i % 2 == 0).encode() + b"\n"


def expected(book, stream):
    with worker(book.programs) as process:
        packet = array("I", [0])
        pending = []
        for line, raw in enumerate(stream, 1):
            event = parse(raw)
            packet.extend(book.projection.record(event))
            packet[0] += 1
            pending.append((line, event))
            if len(pending) == 128:
                yield from replies(book, process, packet, pending)
                packet = array("I", [0])
                pending = []
        if pending:
            yield from replies(book, process, packet, pending)


def replies(book, process, packet, pending):
    rows = judge(process, len(book.names), packet)
    for (line, event), hits in zip(pending, rows, strict=True):
        for index in hits:
            yield dict(kind="hit", **book.names[index], line=line, record=event)


def compare(paths, sample=None):
    book = Book()
    book.load(paths)
    refused = {e["occurrence"]: e for e in book.refused}
    fields = sorted({view.name for view in book.projection.slots})
    with tempfile.TemporaryFile() as records, tempfile.TemporaryFile() as account:
        if sample:
            records.writelines(Path(sample).read_bytes().splitlines(keepends=True))
        else:
            records.writelines(events(fields))
        records.seek(0)
        count = sum(1 for _ in records)
        records.seek(0)
        # The two readers need independent offsets even while stdout is full.
        with tempfile.TemporaryFile() as oracle_input:
            oracle_input.writelines(records)
            oracle_input.seek(0)
            records.seek(0)
            run = subprocess.Popen([ROOT / "sigma-check", *paths], stdin=records,
                                   stdout=subprocess.PIPE, stderr=account)
            try:
                hits = set()
                extra = Counter()
                wanted = iter(expected(book, oracle_input))
                current = next(wanted, None)
                total = 0
                for raw in run.stdout:
                    actual = json.loads(raw)
                    total += 1
                    occ = actual["occurrence"]
                    hits.add(occ)
                    if occ in refused:
                        extra[occ] += 1
                        continue
                    assert actual == current, (actual, current)
                    current = next(wanted, None)
                assert current is None, current
                assert run.wait(timeout=30) == 1
            finally:
                if run.poll() is None:
                    run.kill()
                    run.wait()
        account.seek(0)
        errors = list(map(json.loads, account))
        summary = errors.pop()
        rejected = {x["occurrence"]: x for x in errors if x["kind"] == "refused"}
        absent = {x["occurrence"] for x in errors if x["kind"] == "fields_absent"}
        assert rejected.keys() <= refused.keys(), [x for i, x in rejected.items() if i not in refused][:5]
        assert all(x["source"] == refused[i]["source"] for i, x in rejected.items())
        assert all(x["line"] > 0 and x["column"] > 0 for x in rejected.values())
        assert summary["inputs"] == book.inputs and summary["refused"] == len(rejected)
        assert summary["lines"] == summary["records"] == count and not summary["incomplete"]
        assert summary["accepted"] * count == summary["comparisons"]
        assert summary["hits"] == total and len(absent) == summary["fields_absent"]
        print(summary)
        print("shared", len(book.names), "matching hits", total - sum(extra.values()),
              "distinct rules hitting", len(hits), "absent with no hit", len(absent - hits))
        for i in sorted(refused.keys() - rejected.keys()):
            print("admission difference", i, refused[i]["source"], refused[i]["reason"], extra[i])
        assert not extra.keys() & rejected.keys()


if __name__ == "__main__":
    compare(list(map(Path, sys.argv[1:])), os.getenv("SAMPLE"))
