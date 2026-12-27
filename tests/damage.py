"""Damages rules and records, and compares what is still read with PyYAML and Python's json.

Usage: damage.py TREE PROGRAM RULES... TREE is what Bazel builds for //tests/tree. A damaged rule may be refused,
but never read in another way than PyYAML does. A damaged record is read if and only if Python reads it.
"""

import json
import pathlib
import random
import subprocess
import sys
import tempfile

import yaml

from trees import encode

ROUNDS = 6
chance = random.Random(1)


def damaged(data):
    data = bytearray(data)
    for _ in range(chance.randint(1, 3)):
        at = chance.randrange(len(data))
        what = chance.randrange(6)
        if what == 0:
            data[at] = chance.choice(b"'\"#:-|>*&!%@`{}[],?\\ \n\t~0x\x00\xe2")
        elif what == 1:
            del data[at : at + chance.randint(1, 9)]
        elif what == 2:
            data[at:at] = chance.choice([b" ", b"  ", b"\n", b"''", b'"', b": ", b" #", b"- ", b"\\", b"\r\n", b"\xc2\x85", b"---\n"])
        elif what == 3:
            other = chance.randrange(len(data))
            data[at:at] = data[other : other + chance.randint(1, 40)]
        elif what == 4:
            del data[at:]
        else:
            data[at] ^= 1 << chance.randrange(8)
        if not data:
            data = bytearray(b"a: b\n")
    return bytes(data)


def keep(data, why):
    with tempfile.NamedTemporaryFile(suffix=".yml", delete=False) as file:
        file.write(data)
    sys.exit(f"{file.name}: {why}")


def tree_with_space(data, error):
    # PyYAML can reject a separating tab before text or after a list dash.
    # Replace only that tab and still require the entire tree to agree.
    mark = getattr(error, "problem_mark", None)
    if mark is None:
        return None
    text = data.decode()
    at = mark.index
    if not text.startswith("\t", at) or text[at - mark.column:at].strip(" ") not in ("", "-"):
        return None
    try:
        return encode(yaml.compose(text[:at] + " " + text[at + 1:], Loader=yaml.CBaseLoader))
    except yaml.YAMLError:
        return None


def rules():
    good = [path.read_bytes() for root in roots for path in sorted(pathlib.Path(root).rglob("*.yml"))]
    read = refused = tabs = 0
    with tempfile.TemporaryDirectory() as folder:
        for data in good * ROUNDS:
            data = damaged(data).replace(b"\r\n", b"\n").replace(b"\r", b"\n")  # As the program does before it reads.
            path = pathlib.Path(folder) / "rule.yml"
            path.write_bytes(data)
            done = subprocess.run([tree, path], capture_output=True, timeout=60)
            if done.returncode:
                keep(data, f"tree exited with {done.returncode}: {done.stderr!r}")
            if done.stdout == b"!":
                refused += 1
                continue
            try:
                expected = encode(yaml.compose(data, Loader=yaml.CBaseLoader))
            except yaml.YAMLError as error:
                expected = tree_with_space(data, error)
                if expected is None:
                    keep(data, f"PyYAML refuses it: {error}")
                tabs += 1
            else:
                read += 1
            if done.stdout != expected:
                keep(data, "PyYAML reads it in another way")
    print(f"damaged rules: {read} read as PyYAML reads them, {refused} refused, {tabs} with a tab that PyYAML refuses")


def fields(pairs):
    names = [name for name, _ in pairs]
    if len(names) != len(set(names)):
        raise ValueError("a name twice")
    return dict(pairs)


def refuse(number):
    raise ValueError(number)


def flat(line):
    """What a record may be, by Python's reader: flat, and without fractions. None if it isn't one."""
    try:
        record = json.loads(line.decode(), object_pairs_hook=fields, parse_constant=refuse, parse_float=refuse)
    except (ValueError, RecursionError):
        return None
    if not isinstance(record, dict) or any(isinstance(value, (dict, list)) for value in record.values()):
        return None
    return record


def records():
    image = "C:\\a\u00e9\"\n"
    good = [json.dumps({"EventID": n, "Image": image, "A b": None, "x": True, "n": -15}, ensure_ascii=n % 2 == 0).encode()
            for n in range(200)]
    lines = [damaged(line).replace(b"\n", b"") for line in good * 200]
    with tempfile.NamedTemporaryFile("w", suffix=".yml") as rule:
        rule.write("title: T\nlogsource: {product: test}\ndetection:\n  a:\n    Image|exists: true\n  condition: a or not a\n")
        # The first rule checks acceptance and the input echo. Two more use the decoded text and boolean.
        rule.write("---\ntitle: Value\nlogsource: {product: test}\ndetection:\n  a:\n"
                   f"    Image|cased: {json.dumps(image)}\n  condition: a\n")
        rule.write("---\ntitle: Boolean\nlogsource: {product: test}\ndetection:\n  a:\n    x: true\n  condition: a\n")
        rule.flush()
        done = subprocess.run([program, "--any-log", "--json", rule.name], input=b"\n".join(lines) + b"\n", capture_output=True)
    rows = [json.loads(line) for line in done.stdout.split(b"\n")[:-1]]
    hits = {hit["line"]: hit["record"] for hit in rows if hit["rule"] == 1}
    matches = {hit["line"] for hit in rows if hit["rule"] == 2}
    booleans = {hit["line"] for hit in rows if hit["rule"] == 3}
    if done.returncode != 2 or len(hits) + len(matches) + len(booleans) != len(rows):
        sys.exit("wrong status or unexpected hits on damaged records")
    read = 0
    rejected = []
    for number, line in enumerate(lines, 1):
        wanted = flat(line)
        if (number in matches) != (wanted is not None and wanted.get("Image") == image):
            sys.exit(f"wrong match for decoded Image on line {number}")
        x = wanted.get("x") if wanted is not None else None
        if (number in booleans) != (x is True or (isinstance(x, str) and x.lower() == "true")):
            sys.exit(f"wrong match for boolean on line {number}")
        if number in hits:
            # In Python True == 1. Keep that distinction when comparing JSON.
            if json.dumps(hits[number], sort_keys=True) != json.dumps(wanted, sort_keys=True):
                sys.exit(f"a damaged record is read in another way: {line!r}")
            read += 1
        elif wanted is not None:
            sys.exit(f"refused, though Python reads it: {line!r}")
        else:
            rejected.append(number)
    account = [json.loads(line) for line in done.stderr.splitlines()]
    if [row["line"] for row in account if row["kind"] == "record_error"] != rejected:
        sys.exit("wrong line numbers for refused records")
    if account[-1]["kind"] != "summary" or account[-1]["record_errors"] != len(rejected) or account[-1]["status"] != 2:
        sys.exit("wrong summary on damaged records")
    print(f"damaged records: {read} read as Python reads them, {len(lines) - read} refused by both")


if __name__ == "__main__":
    tree, program, *roots = sys.argv[1:]
    records()
    rules()
