"""Static checker boundary cases. Each case runs against the built executable."""

import base64
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
HEADER = "title: Toy\nlogsource: {product: test}\ndetection:\n"


def rule(body, condition="s"):
    return HEADER + "  s: " + body + "\n  condition: " + condition + "\n"


def field(body):
    return rule("{" + body + "}")


def check(binary, folder, name, source, lines, hits, errors=(), reason=None, absent=False):
    path = Path(folder) / "probe.yml"
    path.write_bytes(source.encode())
    run = subprocess.run([binary, path], input=lines, capture_output=True, timeout=15)
    rows = [json.loads(s) for s in run.stderr.splitlines()]
    summary = rows.pop()
    assert summary["kind"] == "summary" and not summary["incomplete"], name
    expected = int(reason is not None) + 2 * bool(errors)
    assert run.returncode == expected, (name, run.returncode, rows[:2])
    assert [row["line"] for row in rows if row["kind"] == "record_error"] == list(errors), name
    assert [json.loads(s)["line"] for s in run.stdout.splitlines()] == hits, name
    assert summary["record_errors"] == len(errors) and summary["hits"] == len(hits), name
    assert summary["records"] + len(errors) == len(lines.split(b"\n")) - int(lines.endswith(b"\n")), name
    warnings = [x for x in rows if x["kind"] == "fields_absent"]
    assert len(warnings) == int(absent) and summary["fields_absent"] == len(warnings), name
    if reason:
        refused = [x for x in rows if x["kind"] == "refused"]
        assert len(refused) == 1 and reason in refused[0]["reason"], (name, refused)
        assert refused[0]["line"] > 0 and refused[0]["column"] > 0, name


def cases(binary, folder):
    def probe(*args, **kwargs):
        check(binary, folder, *args, **kwargs)

    xs = b'{"F":"x"}\n'
    probe("comments", rule("\n    F: x#y # comment"), xs + b'{"F":"x#y"}\n', [2])
    probe("quotes", field(r'''F: "x\u0023y"'''), b'{"F":"x#y"}\n', [1])
    probe("quote pair", field("F: 'can''t'"), b'{"F":"can\'t"}\n', [1])
    probe("literal", rule("\n    F: |-\n      a\n      b"), b'{"F":"a\\nb"}\n', [1])
    probe("fold", rule("\n    F: >-\n      a\n      b"), b'{"F":"a b"}\n', [1])
    probe("duplicate", field("F: x, 'F': y"), xs, [], reason="duplicate")
    probe("anchor", field("F: &a x"), xs, [], reason="anchor")
    probe("tag", field("F: !!str x"), xs, [], reason="tag")
    probe("merge", field("<<: {F: x}"), xs, [], reason="merge")
    probe("alias", field("F: *x"), xs, [], reason="alias")
    probe("filter", "filter:\n  rules:\n    - abc\n", xs, [], reason="filter")
    probe("correlation", "correlation:\n  type: event_count\n", xs, [], reason="correlation")
    for token in ("no", "1e3", "0x10", "012", "2026-12-26", "1.0", "NULL"):
        probe("ambiguous " + token, field("F: " + token), xs, [], reason="ambiguous")
    probe("version", field("F: 1.2.3"), b'{"F":"1.2.3"}\n', [1])
    probe("typed", field("F: 7"), b'{"F":"7"}\n{"F":7}\n', [2])
    probe("precision", field("F: 18446744073709551617"),
          b'{"F":18446744073709551616}\n{"F":18446744073709551617}\n', [2])
    probe("record", field("F: x"),
          b'{"F":"x","\\u0046":"x"}\n{"F":"\\ud800"}\n{"F":{}}\n{"F":1e3}\n'
          b'{"F":"\xff"}\n{"F":' + b"9" * 129 + b'}\n' + xs, [7], range(1, 7))
    boundary = {str(i): i for i in range(255)}
    boundary["F"] = "{[\\\"x:y"
    valid = json.dumps(boundary).encode()
    boundary["extra"] = 1
    probe("member limit", field("F|exists: true"),
          valid + b"\n" + json.dumps(boundary).encode() + b"\n" + xs, [1, 3], [2])
    probe("integer bound", field("F: " + "9" * 128),
          b'{"F":' + b"9" * 128 + b'}\n{"F":' + b"9" * 129 + b'}\n', [1], [2])
    probe("surrogates", field("F: x"),
          b'{"F":"\\udc00"}\n{"\\ud800":"x"}\n{"F":"\\ud800a"}\n' + xs, [4], [1, 2, 3])
    probe("ignored nested", field("F: x"), b'{"F":"x","Q":[]}\n{"F":"x","Q":{}}\n' + xs, [3], [1, 2])
    probe("signed zero", field("F: -0"), b'{"F":0}\n{"F":-0}\n{"F":"-0"}\n', [1, 2])
    for flags in ("re", "re|i", "re|m", "re|s", "re|i|m|s"):
        probe(flags, field("F|" + flags + ": '^x$'"), xs, [], reason="re")
    probe("expand", field("F|expand: '%placeholder%'"), xs, [], reason="expand")
    probe("key escape", field(r'F: x, "\u0046": y'), xs, [], reason="duplicate")
    probe("invalid escape", field(r'F: "\uD800"'), xs, [], reason="Unicode")
    probe("pair", field("F: '?'"), b'{"F":"\\ud800\\udc00"}\n{"F":"xy"}\n', [1])
    probe("fold case", field("F: 'ss'"), '{"F":"\u00df"}\n'.encode(), [])
    probe("dash", field("F|windash: '-x'"), b'{"F":"\\u2013X"}\n', [1])
    probe("metadata", rule("['secret']"), b'{"__id":"secret"}\n{"K":"secret"}\n', [2])
    probe("missing", field("F|exists: false"), b'{"f":"x"}\n', [1], absent=True)
    probe("seen null", field("F|exists: true"), b'{"F":null}\n', [1])
    probe("cidr", field("F|cidr: '10.0.0.0/9'"),
          b'{"F":"10.127.255.255"}\n{"F":"10.128.0.0"}\n{"F":"::1"}\n', [1])
    probe("ipv6", field("F|cidr: '2001:db8::/32'"),
          b'{"F":"2001:DB8::2"}\n{"F":"2001:db9::1"}\n{"F":"bad"}\n', [1])
    probe("fieldref", field("F|fieldref: G"),
          b'{}\n{"F":"X","G":"x"}\n{"F":1,"G":"1"}\n{"F":null,"G":null}\n', [2, 4])
    probe("contains fieldref", field("F|fieldref|contains: G"),
          b'{"F":"ab*cd","G":"b*"}\n{"F":"abc","G":"b*"}\n', [1])
    for mode, codec in (("", "utf-8"), ("wide|", "utf-16le")):
        needle = "plain text"
        encoded = [base64.b64encode(b"x" * n + needle.encode(codec) + b"yz") for n in range(3)]
        stream = b"".join(b'{"F":"' + s + b'"}\n' for s in encoded)
        probe("offset " + mode, field(f"F|{mode}base64offset|contains: '{needle}'"), stream + xs, [1, 2, 3])
    probe("base64", field("F|base64|contains: 'abcd'"), b'{"F":"YWJjZA=="}\n', [1])


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir=sys.argv[1]) as folder:
        cases(sys.argv[2] if len(sys.argv) > 2 else ROOT / "sigma-check", folder)
    print("reader cases passed")
