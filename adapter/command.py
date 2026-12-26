"""Rule and record accounting for sigma-check."""

import argparse
from array import array
from dataclasses import dataclass, field
import json
from pathlib import Path
import sys

from .model import MAX_FRAME, Projection, Refusal
from .reader import documents, read_rule
from .stream import judge, worker

FILE_LIMIT = 4 * 1024 * 1024
BATCH_LIMIT = 2 * 1024 * 1024
BATCH_LINES = 256


def emit(target, **fields):
    print(json.dumps(fields, separators=(",", ":"), allow_nan=False), file=target)


def files(path):
    try:
        if path.is_symlink():
            yield path, "symbolic link"
        elif path.is_dir():
            children = sorted(path.iterdir())
            if not children:
                yield path, "empty directory"
            for child in children:
                yield from files(child)
        elif path.is_file():
            yield path, None
        else:
            yield path, "missing or non-regular file"
    except (OSError, RecursionError) as error:
        yield path, str(error)


def candidates(path, problem):
    if problem:
        yield str(path), None, problem
        return
    try:
        with path.open("rb") as handle:
            content = handle.read(FILE_LIMIT + 1)
        if len(content) > FILE_LIMIT:
            raise Refusal("rule file exceeds 4 MiB")
        for index, document in enumerate(documents(content), 1):
            yield f"{path}#{index}", document, None
    except (OSError, Refusal) as error:
        yield str(path), None, str(error)


@dataclass
class Book:
    projection: Projection = field(default_factory=Projection)
    programs: list = field(default_factory=list)
    names: list = field(default_factory=list)
    refused: list = field(default_factory=list)
    inputs: int = 0

    def load(self, paths):
        for root in paths:
            for path, problem in files(root):
                for source, content, issue in candidates(path, problem):
                    self.inputs += 1
                    label = dict(source=source, occurrence=self.inputs)
                    try:
                        if issue:
                            raise Refusal(issue)
                        rule = read_rule(content, source, label)
                        label.update(id=rule.identity, title=rule.title, author=rule.author)
                        program = self.projection.encode(rule.tree)
                    except Refusal as error:
                        self.refused.append(dict(label, reason=str(error)))
                        continue
                    self.names.append(label)
                    self.programs.append(program)
        if self.inputs != len(self.names) + len(self.refused) or len(self.names) != len(self.programs):
            raise OSError("incomplete rule account")


def unique(pairs):
    fields = {}
    for key, value in pairs:
        if key in fields:
            raise Refusal(f"duplicate JSON key {key!r}")
        key.encode("utf-8")
        if isinstance(value, (dict, list)):
            raise Refusal(f"nested value at {key!r}, expected a flat event")
        if isinstance(value, str):
            value.encode("utf-8")
        fields[key] = value
    if len(fields) > 256:
        raise Refusal('over 256 JSON fields')
    return fields


def invalid_number(text):
    raise Refusal(f"unsupported JSON number {text[:40]!r}")


def integer(text):
    return int(text) if len(text) <= 128 else invalid_number(text)


def parse(line):
    event = json.loads(line.decode("utf-8"), object_pairs_hook=unique,
                       parse_int=integer, parse_float=invalid_number, parse_constant=invalid_number)
    if not isinstance(event, dict):
        raise Refusal("expected JSON object")
    return event


@dataclass
class Account:
    lines: int = 0
    errors: int = 0
    records: int = 0
    hits: int = 0
    incomplete: bool = False

    def process(self, book, process, stream):
        packet = array("I", [0])
        pending = []
        raw_size = 0
        while line := stream.readline(FILE_LIMIT + 1):
            self.lines += 1
            try:
                if len(line) > FILE_LIMIT:
                    while line and not line.endswith(b"\n"):
                        line = stream.readline(FILE_LIMIT + 1)
                    raise Refusal("record exceeds 4 MiB")
                event = parse(line)
                fields = book.projection.record(event)
            except (ValueError, RecursionError, OverflowError) as error:
                self.errors += 1
                emit(sys.stderr, kind="record_error", line=self.lines, reason=str(error)[:400])
                continue

            if pending and (len(pending) >= BATCH_LINES or raw_size + len(line) > BATCH_LIMIT
                            or 4 * (len(packet) + len(fields)) > MAX_FRAME):
                self.flush(book, process, packet, pending)
                packet = array("I", [0])
                pending = []
                raw_size = 0
            packet.extend(fields)
            pending.append((self.lines, event))
            raw_size += len(line)
        if pending:
            self.flush(book, process, packet, pending)

    def flush(self, book, process, packet, pending):
        packet[0] = len(pending)
        rows = judge(process, len(book.names), packet)
        for (line, event), hits in zip(pending, rows, strict=True):
            for index in hits:
                emit(sys.stdout, kind="hit", **book.names[index], line=line, record=event)
                self.hits += 1
            self.records += 1
        sys.stdout.flush()

    def close(self, book):
        for refusal in book.refused:
            emit(sys.stderr, kind="refused", **refusal)
        incomplete = self.incomplete or self.lines != self.records + self.errors
        emit(sys.stderr, kind="summary", inputs=book.inputs, accepted=len(book.names),
             refused=len(book.refused), lines=self.lines, records=self.records,
             record_errors=self.errors, comparisons=self.records * len(book.names),
             hits=self.hits, incomplete=incomplete)
        return int(bool(book.refused)) | (2 if self.errors or incomplete else 0)


def main():
    parser = argparse.ArgumentParser(description="Check preselected flat JSON lines against Sigma rules.")
    parser.add_argument("rules", nargs="+", type=Path, metavar="RULES")
    paths = parser.parse_args().rules
    book, account = Book(), Account()
    try:
        book.load(paths)
        accepted = [item["occurrence"] - 1 for item in book.names]
        refused = [item["occurrence"] - 1 for item in book.refused]
        with worker(book.programs, accepted, refused) as process:
            account.process(book, process, sys.stdin.buffer)
    except OSError as error:
        account.incomplete = True
        emit(sys.stderr, kind="incomplete", reason=str(error))
    return account.close(book)
