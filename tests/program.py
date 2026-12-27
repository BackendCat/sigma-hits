"""Runs the program on small rules and records, and looks at hits, account, status and report.

Usage: program.py. SIGMA_HITS names another program than the one that Bazel built.
"""

import base64
import itertools
import json
import os
import pathlib
import random
import re
import resource
import subprocess
import tempfile

PROGRAM = os.environ.get("SIGMA_HITS", "bazel-bin/cli/sigma_hits")
FOLDER = tempfile.TemporaryDirectory()
checks = 0
section = ''


def equal(name, got, wanted):
    global checks
    checks += 1
    if got != wanted:
        raise SystemExit(f"CHECK {section}: {name}: got {got!r}, not {wanted!r}")


def rule(body, condition="s", log="{product: test}", title="Toy", level="high"):
    return (f"title: {title}\nlevel: {level}\nlogsource: {log}\ndetection:\n"
            f"  s: {body}\n  condition: {condition}\n")


def field(body, **more):
    return rule("{" + body + "}", **more)


def folder(files):
    path = pathlib.Path(tempfile.mkdtemp(dir=FOLDER.name))
    for name, text in files.items():
        (path / name).parent.mkdir(exist_ok=True)
        (path / name).write_bytes(text if isinstance(text, bytes) else text.encode())
    return path


def call(arguments, lines):
    return subprocess.run([PROGRAM, *arguments], input=lines, capture_output=True, timeout=60)


def run(source, lines, mode=("--any-log",)):
    done = call([*mode, "--json", folder({"rule.yml": source}) / "rule.yml"], lines)
    account = [json.loads(line) for line in done.stderr.splitlines()]
    hits = [json.loads(line) for line in done.stdout.splitlines()]
    rules = [row for row in account if row["kind"] == "rule"]
    assert account[-1]["kind"] == "summary" and account[-1]["status"] == done.returncode
    equal("hit counts", (account[-1]["hits"], sum(row.get("hits", 0) for row in rules)), (len(hits), len(hits)))
    # A rule that hit is never among those that could not.
    equal("rules that hit", [row for row in rules if row.get("hits") and row["fate"] != "ran"], [])
    return done.returncode, hits, rules, account


def case(name, source, lines, wanted, errors=(), reason=None):
    status, hits, rules, account = run(source, lines)
    equal(name, [hit["line"] for hit in hits], wanted)
    equal(name + ": bad records", [row["line"] for row in account if row["kind"] == "record_error"], list(errors))
    if reason is not None:
        equal(name + ": refused", (rules[0]["fate"], reason in rules[0].get("reason", "")), ("refused", True))
        equal(name + ": place", rules[0]["line"] > 0 and rules[0]["column"] > 0, True)
    nothing = account[-1]["lines"] == account[-1]["record_errors"] or reason is not None
    equal(name + ": status", status, (reason is not None) + 2 * (bool(errors) or nothing))


def answers(name, body, events, wanted, **more):
    lines = b"".join(json.dumps(event).encode() + b"\n" for event in events)
    source = body if body.startswith("title") else rule(body if body[0] == "[" else "{" + body + "}", **more)
    _, hits, _, _ = run(source, lines)
    equal(f"{name}: {body}", [hit["line"] for hit in hits], [i for i, yes in enumerate(wanted, 1) if yes])


def reading():
    xs = b'{"F":"x"}\n'
    case("comments", rule("\n    F: x#y # comment"), xs + b'{"F":"x#y"}\n', [2])
    case("quotes", field(r'''F: "x\u0023y"'''), b'{"F":"x#y"}\n', [1])
    case("quote pair", field("F: 'can''t'"), b'{"F":"can\'t"}\n', [1])
    case("literal", rule("\n    F: |-\n      a\n      b"), b'{"F":"a\\nb"}\n', [1])
    case("fold", rule("\n    F: >-\n      a\n      b"), b'{"F":"a b"}\n', [1])
    case("duplicate", field("F: x, 'F': y"), xs, [], reason="duplicate")
    case("anchor", field("F: &a x"), xs, [], reason="anchor")
    case("tag", field("F: !!str x"), xs, [], reason="tag")
    case("merge", field("<<: {F: x}"), xs, [], reason="merge")
    case("alias", field("F: *x"), xs, [], reason="alias")
    case("filter", "filter:\n  rules:\n    - abc\n", xs, [], reason="filter")
    case("correlation", "correlation:\n  type: event_count\n", xs, [], reason="correlation")
    for token in ("no", "1e3", "0x10", "012", "2026-12-26", "1.0", "NULL"):
        case("ambiguous " + token, field("F: " + token), xs, [], reason="ambiguous")
    case("version", field("F: 1.2.3"), b'{"F":"1.2.3"}\n', [1])
    case("typed", field("F: 7"), b'{"F":"7"}\n{"F":7}\n{"F":"07"}\n{"F":true}\n', [1, 2])
    case("precision", field("F: 18446744073709551617"),
          b'{"F":18446744073709551616}\n{"F":18446744073709551617}\n', [2])
    case("record", field("F: x"),
          b'{"F":"x","\\u0046":"x"}\n{"F":"\\ud800"}\n{"F":{}}\n{"F":1e3}\n'
          b'{"F":"\xff"}\n{"F":' + b"9" * 129 + b'}\n' + xs, [7], range(1, 7))
    boundary = {str(i): i for i in range(255)}
    boundary["F"] = "{[\\\"x:y"
    valid = json.dumps(boundary).encode()
    boundary["extra"] = 1
    case("member limit", field("F|exists: true"),
          valid + b"\n" + json.dumps(boundary).encode() + b"\n" + xs, [1, 3], [2])
    case("integer bound", field("F: " + "9" * 128),
          b'{"F":' + b"9" * 128 + b'}\n{"F":' + b"9" * 129 + b'}\n', [1], [2])
    case("surrogates", field("F: x"),
          b'{"F":"\\udc00"}\n{"\\ud800":"x"}\n{"F":"\\ud800a"}\n' + xs, [4], [1, 2, 3])
    case("ignored nested", field("F: x"), b'{"F":"x","Q":[]}\n{"F":"x","Q":{}}\n' + xs, [3], [1, 2])
    fields = b'{}\n{"F":null}\n{"F":""}\n{"F":"x"}\n'
    case("implicit null", rule("\n    F: # omitted"), fields, [1, 2])
    case("implicit null filter", rule("\n    F:", condition="not s"), fields, [3, 4])
    case("quoted empty", rule("\n    F: ''"), fields, [3])
    case("signed zero", field("F: -0"), b'{"F":0}\n{"F":-0}\n{"F":"-0"}\n{"F":"0"}\n', [1, 2, 4])
    zeros = b'{"F":0}\n{"F":-0}\n{"F":"-0"}\n{"F":"0"}\n'
    case("quoted zero together", rule("{F: '-0'}\n  t: {F: '0'}", condition="s and t"), zeros, [1, 2])
    case("quoted zero list", field("F|all: ['-0', '0']"), zeros, [1, 2])
    case("quoted zero as text", field("F|contains|all: ['-0', '0']"), zeros, [3])
    for flags in ("re", "re|i", "re|m", "re|s", "re|i|m|s"):
        case(flags, field("F|" + flags + ": '^x$'"), xs, [1])
    case("expand", field("F|expand: '%placeholder%'"), xs, [], reason="expand")
    case("key escape", field(r'F: x, "\u0046": y'), xs, [], reason="duplicate")
    case("invalid escape", field(r'F: "\uD800"'), xs, [], reason="Unicode")
    case("pair", field("F: '?'"), b'{"F":"\\ud800\\udc00"}\n{"F":"xy"}\n', [1])
    case("fold case", field("F: 'ss'"), '{"F":"\u00df"}\n'.encode(), [])
    case("dash", field("F|windash: '-x'"), b'{"F":"\\u2013X"}\n', [1])
    case("metadata", rule("['secret']"), b'{"__id":"secret"}\n{"K":"secret"}\n', [2])
    case("missing", field("F|exists: false"), b'{"f":"x"}\n', [1])
    case("seen null", field("F|exists: true"), b'{"F":null}\n', [1])
    case("cidr", field("F|cidr: '10.0.0.0/9'"),
          b'{"F":"10.127.255.255"}\n{"F":"10.128.0.0"}\n{"F":"::1"}\n', [1])
    case("ipv6", field("F|cidr: '2001:db8::/32'"),
          b'{"F":"2001:DB8::2"}\n{"F":"2001:db9::1"}\n{"F":"bad"}\n', [1])
    case("fieldref", field("F|fieldref: G"),
          b'{}\n{"F":"X","G":"x"}\n{"F":1,"G":"1"}\n{"F":null,"G":null}\n', [2, 4])
    case("contains fieldref", field("F|fieldref|contains: G"),
          b'{"F":"ab*cd","G":"b*"}\n{"F":"abc","G":"b*"}\n', [1])
    for mode, codec in (("", "utf-8"), ("wide|", "utf-16le")):
        needle = "plain text"
        encoded = [base64.b64encode(b"x" * n + needle.encode(codec) + b"yz") for n in range(3)]
        stream = b"".join(b'{"F":"' + s + b'"}\n' for s in encoded)
        case("offset " + mode, field(f"F|{mode}base64offset|contains: '{needle}'"), stream + xs, [1, 2, 3])
    case("base64", field("F|base64|contains: 'abcd'"), b'{"F":"YWJjZA=="}\n', [1])


def meaning():
    """Sigma 2.1.0: lists, maps, special field values, wildcards, modifiers, conditions."""
    for body, events, wanted in [
        ("EventLog: Security, EventID: [517, 1102]", [{"EventLog": "security", "EventID": 1102}, {"EventID": 517}], [1, 0]),
        ("[EVILSERVICE, 'svchost.exe -n evil']", [{"Message": "EvilService"}, {"EvilService": "x"}], [1, 0]),
        (r"[{Image|endswith: '\\example.exe'}, {Description|contains: 'Test executable'}]",
         [{"Image": r"folder\example.exe"}, {"Description": "a test executable."}, {"Image": "example.exe"}], [1, 1, 0]),
        ("F: 'prog?.exe'", [{"F": "progA.exe"}, {"F": "prog.exe"}, {"F": "progAB.exe"}], [1, 0, 0]),
        ("F: 'antivirus_V*.exe'", [{"F": "antivirus_V21.2.1.exe"}, {"F": "antivirus_V.exe.txt"}], [1, 0]),
        (r"F: 'a\*b'", [{"F": "a*b"}, {"F": "axb"}], [1, 0]),
        (r"F: 'a\\*'", [{"F": "a\\z"}, {"F": "a*"}], [1, 0]),
        (r"F: 'a\b'", [{"F": "a\\b"}], [1]),
        ("F: 'a?b'", [{"F": "a\nb"}, {"F": "a\U0001f33bb"}], [1, 1]),
        ("'|all': [cat, dog]", [{"F": "cats"}, {"F": "Cat", "G": "dog"}, {"G": "dogcat"}], [0, 1, 1]),
        ("F: 'Foo'", [{"F": "fOo"}, {"f": "Foo"}], [1, 0]),
        ("F|cased: 'Foo'", [{"F": "foo"}, {"F": "Foo"}], [0, 1]),
        ("F|exists: true", [{}, {"F": None}, {"F": ""}], [0, 1, 1]),
        ("F|exists: false", [{}, {"F": None}], [1, 0]),
        ("F: null", [{}, {"F": ""}, {"F": None}, {"F": "null"}], [1, 0, 1, 0]),
        ("F: ''", [{}, {"F": ""}, {"F": None}], [0, 1, 0]),
        ("F: true", [{"F": 1}, {"F": True}, {"F": "true"}, {"F": "TRUE"}], [0, 1, 1, 1]),
        ("F: 'true'", [{"F": True}, {"F": False}, {"F": "TRUE"}, {"F": 1}], [1, 0, 1, 0]),
        ("F: 'false'", [{"F": True}, {"F": False}, {"F": "False"}, {}], [0, 1, 1, 0]),
        ("F: 7", [{"F": "7"}, {"F": 7}, {"F": 70}, {"F": "x7"}], [1, 1, 0, 0]),
        ("F: '7'", [{"F": "7"}, {"F": 7}, {"F": 70}], [1, 1, 0]),
        ("F: '07'", [{"F": "07"}, {"F": 7}], [1, 0]),
        ("F|contains|all: [one, two]", [{"F": "one"}, {"F": "two.One"}], [0, 1]),
        ("F|windash: '-k'", [{"F": c + "K"} for c in "-/\u2013\u2014\u2015x"], [1, 1, 1, 1, 1, 0]),
        ("F|endswith: 'ab'", [{"F": "abc"}, {"F": "cab"}], [0, 1]),
        ("F|startswith: 'ab'", [{"F": "abc"}, {"F": "cab"}], [1, 0]),
        ("F: '*'", [{"F": ""}, {"F": None}, {"F": 2}, {}], [1, 0, 1, 0]),
    ]:
        answers("meaning", body, events, wanted)

    names = ("title: T\nlogsource: {product: test}\ndetection:\n  a: {A: 1}\n  b: {B: 2}\n  c: {C: 3}\n"
             "  _hidden: {D: 4}\n  condition: ")
    events = [{"A": 1, "C": 3}, {"B": 2}, {"D": 4}, {"A": 1, "B": 2, "C": 3}]
    for condition, wanted in [
        ("a or b and not c", [1, 1, 0, 1]), ("(a or b) and not c", [0, 1, 0, 0]), ("1 of *", [1, 1, 0, 1]),
        ("_hidden", [0, 0, 1, 0]), ("1 of them", [1, 1, 0, 1]), ("all of them", [0, 0, 0, 1]),
        ("not (a and (b or c))", [0, 1, 1, 0]), ("[a, b]", [1, 1, 0, 1]),
    ]:
        answers("condition", names + condition, events, wanted)

    # Every short pattern on every short text, against Python's own patterns.
    texts = ["".join(x) for n in range(5) for x in itertools.product("ab", repeat=n)]
    patterns = ["".join(p) for n in range(1, 5) for p in itertools.product("ab*?", repeat=n)]
    source = "---\n".join(field(f"F: '{p}'", title=f"'{p}'") for p in patterns)
    _, hits, _, _ = run(source, b"".join(json.dumps({"F": t}).encode() + b"\n" for t in texts))
    got = {(hit["title"], hit["record"]["F"]) for hit in hits}
    wanted = {(p, t) for p in patterns for t in texts
              if re.fullmatch(p.replace("*", ".*").replace("?", "."), t)}
    equal("wildcards", got, wanted)


def expressions():
    def check(name, body, events, wanted, **more):
        records = b"".join(json.dumps(e).encode() + b"\n" for e in events)
        case(name, field(body, **more), records, wanted)

    def matches(name, pattern, texts, wanted, flags=""):
        check(name, f"F|re{flags}: '{pattern}'", [{"F": text} for text in texts], wanted)

    source = "---\n".join(field(f"F|re{flags}: 'x'", title=title) for flags, title in
                           [("|i", "first"), ("", "second"), ("|i", "third")])
    _, hits, _, _ = run(source, b'{"F":"X"}\n')
    equal("flags across documents", sorted(h["title"] for h in hits), ["first", "third"])

    numbers = [{"F": 4624}, {"F": "4624"}, {"F": 7}, {"F": True}, {"F": None}, {}]
    for name, body, wanted in (("regex", "F|re: '^46'", [1, 2]), ("start", "F|startswith: '46'", [1, 2]), ("end", "F|endswith: '24'", [1, 2]),
                               ("part", "F|contains: '62'", [1, 2]), ("wildcard", "F: '46*'", [1, 2]), ("cased", "F|cased: '4624'", [1, 2]),
                               ("anything", "F: '*'", [1, 2, 3, 4]), ("both", "F|re|all: ['^4', '4$']", [1, 2]), ("truth", "F|re: '^true$'", [4]),
                               ("null", "F|re: '^$'", []), ("two kinds", "F: ['46*', 7]", [1, 2, 3])):
        check("number as text: " + name, body, numbers, wanted)
    check("number as text: not", "F|re: '^46'", numbers, [3, 4, 5, 6], condition="not s")

    matches("no literal across an optional part", "^ab?c(de)*f$", ["abcf", "acf", "acdedef", "abf"], [1, 2, 3])
    matches("folds to one letter", "^KS$", ["ks", "\u212a\u017f", "k\u00df"], [1, 2], "|i")
    for flag, pattern, text in (("i", "^a$", "A"), ("m", "^a$", "a\n"), ("s", "a.", "a\n")):
        source = "---\n".join(field(f"F|re{mods}: '{pattern}'", title=title) for mods, title in ((f"|{flag}", "with"), ("", "without")))
        _, hits, _, _ = run(source, json.dumps({"F": text}).encode() + b"\n")
        equal("one file, with and without " + flag, [h["title"] for h in hits], ["with"])

    matches("search", "ab", ["xaby", "AB", "a"], [1])
    matches("scalar", "^.$", ["", "xy", "\U0001f63a", "e\u0301", "\n", "\r"], [3, 6])
    matches("end", "x$", ["x", "x\n", "x\r\n"], [1])
    matches("lines", "^x$", ["z\nx\ny", "x\r\n", "x\n"], [1, 3], "|m")
    matches("dot all", "^a.b$", ["A\nb", "a\rb", "aab", "ab"], [1, 2, 3], "|i|s")
    matches("case", "(?i)^[a-z\u00df]$", ["K", "\u212a", "\u1e9e", "ss", "1"], [1, 2, 3])
    matches("negative case", "^[^a-z]$", ["X", "0", "\u017f"], [2], "|i")
    matches("word", r"^\w\b", ["A.", "\u00e9", "2\u00e9", "_", "ax"], [1, 3, 4])
    matches("not boundary", r"^\B", ["", "x", "_", "\u00e9", "-"], [1, 4, 5])
    matches("digit", r"^\d$", ["0", "\u0662", " "], [1])
    matches("space", r"^\s$", ["\t", " ", "\u000b", "\u00a0"], [1, 2, 3])
    matches("escaped", r"^\[\w+\]\\\.$", ["[id]\\.", "[id]x."], [1])
    matches("counts", "^(?:ab|x){2,3}?y{0}z{2,}$", ["xzz", "xabzz", "xxxxzz", "ababxzzz"], [2, 4])
    matches("zero", "(a?)*$", ["", "b", "aa"], [1, 2, 3])
    matches("nullable loop", "^((^|a)?)*b$", ["", "b", "ab", "aaab", "aabb"], [2, 3, 4])
    matches("optional", "^(first)?(a|bc)last$", ["alast", "bclast", "firstalast", "last"], [1, 2, 3])
    matches("last cell", "a{1000}b{1000}c{45}[df]", ["a" * 1000 + "b" * 1000 + "c" * 45 + "f"], [1])
    case("one cell over", field("F|re: 'a{1000}b{1000}c{45}[dfh]'"), b'{}\n', [], reason="8192")
    matches("nested", "^(a+)+$", ["a" * 1000000, "a" * 999999 + "!"], [1])
    check("any regex", "F|re: ['a$', '^b']", [{"F": "ba"}, {"F": "xa"}, {"F": "x"}], [1, 2])
    check("both regex", "F|re|all: ['a$', '^b']", [{"F": "ba"}, {"F": "xa"}, {"F": "b"}], [1])
    check("not regex", "F|re: '^$'", [{"F": ""}, {}, {"F": "x"}], [2, 3], condition="not s")
    check("keyword regex", "'|re': '^ABC$'", [{"__id": "ABC"}, {"F": "abc"}, {"G": "ABC"}], [3])
    check("all keyword regex", "'|all|re|i': ['^a', 'b$']", [{"F": "A"}, {"F": "A", "G": "b"}], [2])
    check("two views", "F|re: 'ABC', F: 'abc'", [{"F": "ABC"}, {"F": "abc"}], [1])
    xs = b'{"F":"x"}\n'
    for pattern, reason in (("(?=x)", "lookaround"), (r"(x)\1", "backreference"), ("(x", "parenthesis"),
                            ("x++", "possessive"), ("[", "unclosed"), ("[z-a]", "reversed"), ("x{3,2}", "range"),
                            ("x{1001}", "1000"), ("(a{999}){999}", "8192"), (r"\p{L}", "escape"),
                            ("(" * 65 + ")" * 65, "depth"), ("a" * 4097, "4096")):
        case("invalid " + reason, field(f"F|re: '{pattern}'", condition="not s"), xs, [], reason=reason)
    for mod in ("re|contains", "i|re", "s", "re|x", "re|re", "re|cased"):
        case("bad flags " + mod, field("F|" + mod + ": 'a'"), xs, [], reason="modifier")
    case("bad arm", field("F|re: ['x', '(']"), xs, [], reason="parenthesis")
    case("unused", rule("{F: x}\n  unused: {F|re: '('}"), xs, [], reason="parenthesis")


def random_expressions():
    """Whether anything matches, for expressions and texts drawn at random, against Python. Python gets our classes written out."""
    draw = random.Random(2612)
    word = "(?-i:[0-9A-Za-z_])"
    ours = {r"\w": word, r"\W": word.replace("[", "[^"), r"\d": "[0-9]", r"\s": "[\t-\r ]", r"\S": "[^\t-\r ]", "$": r"\Z",
            r"\b": f"(?:(?<!{word})(?={word})|(?<={word})(?!{word}))"}

    def part(depth):
        """The same expression for us and for Python."""
        if draw.random() < 0.1:
            same = draw.choice(["^", "$", r"\b"])
            return same, "$" if same == "$" and "m" in flags else ours.get(same, same)
        if depth and draw.random() < 0.3:
            mine, theirs = arms(depth - 1)
            mine, theirs = f"({mine})", f"({theirs})"
        else:
            mine = draw.choice([*"aaaaaabbbbbbckS", "[ab]", "[^a]", ".", r"\w", r"\W", r"\d", r"\s", r"\S", r"\."])
            theirs = ours.get(mine, mine)
        count = draw.choice(["", "", "", "", "", "?", "?", "*", "+", "{2}", "{0,2}", "{1,2}", "{2,}", "{0}", "*?"])
        return mine + count, theirs + count

    def arms(depth):
        pairs = [[part(depth) for _ in range(draw.randint(0, 5))] for _ in range(draw.choice([1, 1, 2]))]
        return tuple("|".join("".join(p[side] for p in arm) for arm in pairs) for side in (0, 1))

    texts = ["".join(draw.choices("aaaaabbbbbccAkKsS.0 \n\u212a\u017f\u00e9", k=draw.randint(0, 9))) for _ in range(100)]
    rules, wanted = [], set()
    for number in range(4000):
        flags = draw.choice(["", "", "i", "m", "s", "ims"])
        mine, theirs = arms(1)
        rules.append(field("|".join(["F", "re", *flags]) + f": '{mine}'", title=f"t{number}"))
        search = re.compile(theirs, sum(getattr(re, flag.upper()) for flag in flags)).search
        wanted |= {(number, line) for line, text in enumerate(texts, 1) if search(text)}
    status, hits, _, _ = run("---\n".join(rules), b"".join(json.dumps({"F": t}).encode() + b"\n" for t in texts))
    got = {(int(h["title"][1:]), h["line"]) for h in hits}
    equal("random expressions", (status, sorted(got ^ wanted)[:3] and [(rules[n], texts[line - 1]) for n, line in sorted(got ^ wanted)[:3]]), (0, []))


def refused():
    for body in ("F|unknown: 2", "F|all: [a]", "F: [null, x]", "'|all': [cat]", "'|new': [cat, dog]", "F|contains: 4",
                 "F: []", "F|startswith|contains: x", "F|exists: 'true'", "F: {a: b}"):
        case("refused " + body, field(body), b"{}\n", [], reason="")
    for condition in ("missing", "1 of nowhere*", "s or", "s extra", "2 of them", ""):
        case("condition " + condition, field("F: 1", condition=condition), b"{}\n", [], reason="")


SYSMON = "Microsoft-Windows-Sysmon/Operational"


def end(records, status=0):
    return b'{"__end":"evtx","records":%d,"status":%d}\n' % (records, status)


def seam():
    log = "{product: windows}"
    source = field("F: x", log=log)
    path = folder({"rule.yml": source})
    hit = b'{"F":"x"}\n'
    miss = b'{"F":"y"}\n'
    first = miss + end(1)
    both = first + hit + miss + end(2)
    warning = b"The log ended early. Nothing can be said about the rest."

    # Only a boundary between whole runs is indistinguishable from a complete stream.
    for cut in range(len(both) + 1):
        data = both[:cut]
        ok = cut in (len(first), len(both))
        text = call(["--windows", path], data)
        equal(f"cut {cut}", (text.returncode, text.stdout.startswith(warning), b"No rule hit." in text.stdout),
              (0 if ok else 2, not ok, cut == len(first)))
        status, _, _, rows = run(source, data, ["--windows"])
        equal(f"JSON cut {cut}", (status, rows[-1]["complete"], any(r["kind"] == "evtx_error" for r in rows)),
              (text.returncode, ok, not ok))

    status, hits, rules, rows = run(source, both, ["--windows"])
    equal("two runs", (status, [h["line"] for h in hits], rules[0]["records"], rows[-1]["lines"], rows[-1]["end_lines"]),
          (0, [3], 3, 5, 2))
    empty = call(["--windows", path], end(0))
    equal("an empty run is closed but idle", (empty.returncode, warning in empty.stdout, b"Records: 0 read" in empty.stdout),
          (2, False, True))
    equal("empty runs beside events", call(["--windows", path], end(0) + first + end(0)).returncode, 0)
    equal("end not a field", run(field("__end: evtx", log=log), first, ["--windows"])[2][0]["fate"], "could_not_hit")
    for mode in (["--any-log"], ["--log", "product=windows"]):
        status, hits, _, rows = run(field("__end: evtx", log=log), end(19, 1), mode)
        equal(str(mode), (status, len(hits), "end_lines" in rows[-1]), (0, 1, False))

    for data in (hit + end(0), hit + end(2), hit + end(2) + first, first + hit + end(2), first + end(1),
                 first + b"\n", hit + end(1) + b"junk", hit + end(1)[:-1]):
        done = call(["--windows", path], data)
        equal(f"bad count or tail {data}", (done.returncode, done.stdout.startswith(warning)), (2, True))
    for bad in (b'"1"', b'-1', b'1.0', b'1e0', b'null', b'true', b'18446744073709551616'):
        data = miss + end(1).replace(b':1', b':' + bad)
        equal(f"bad count {bad}", call(["--windows", path], data).returncode, 2)
    for bad in (b'"0"', b'-1', b'0.0', b'0e0', b'null', b'false', b'256'):
        data = miss + end(1).replace(b':0', b':' + bad)
        equal(f"bad status {bad}", call(["--windows", path], data).returncode, 2)
    for bad in (b'{"__end":"evtx"}\n', end(1).replace(b'evtx', b'other'), end(1).replace(b'}', b',"F":"x"}'),
                end(1).replace(b'}', b',"records":1}')):
        done = call(["--windows", path], miss + bad + first)
        equal(f"bad end {bad}", (done.returncode, done.stdout.startswith(warning), b"Hits by level" in done.stdout),
              (2, True, False))

    for code, why in ((1, b"damage"), (2, b"failed"), (255, b"error")):
        data = miss + end(1, code) + first
        done = call(["--windows", path], data)
        equal(f"evtx {code}", (done.returncode, why in done.stdout.splitlines()[0],
                               f"status {code}".encode() in done.stdout, b"No rule hit." in done.stdout), (2, True, True, False))
        status, _, _, rows = run(source, data, ["--windows"])
        equal(f"JSON evtx {code}", (status, rows[-1]["complete"], rows[0]["kind"], rows[0]["status"], rows[0]["line"]),
              (2, False, "evtx_error", code, 2))
    status, _, _, rows = run(source, hit + end(0, 1) + end(0, 2), ["--windows"])
    equal("count and reader errors", (status, [r.get("status") for r in rows if r["kind"] == "evtx_error"]), (2, [None, 1, 2]))
    mixed = source + "---\n" + field("F|re: '('", log=log)
    equal("bad input and refused rule", run(mixed, hit, ["--windows"])[0], 3)

    # The count is of emitted lines, even when a rule cannot see one.
    for bad in (b"junk\n", b"x" * (4 * 1024 * 1024) + b"\n"):
        status, hits, _, rows = run(source, bad + hit + end(2), ["--windows"])
        equal("unreadable line", (status, hits[0]["line"], rows[-1]["complete"], rows[-1]["record_errors"]), (2, 2, True, 1))
    done = call(["--windows", path], miss + b"junk\n" + end(2))
    equal("right count but unreadable event", (done.returncode, b"No rule hit." in done.stdout,
          b"NOT read: line 2" in done.stdout, warning in done.stdout), (2, False, True, False))
    data = miss.rstrip() + b" " * (65536 - len(miss) - 3) + b"\n" + end(1)
    equal("end across reads", call(["--windows", path], data).returncode, 0)


def widths():
    # evtx can emit 1024 fields. A public CAPI2 event has 285.
    source = field("F: x", log="{product: windows}")
    for size in (256, 257, 285, 1024, 1025):
        record = {f"key{i}": i for i in range(size - 1)}
        record["F"] = "x"
        line = json.dumps(record).encode() + b"\n"
        for mode in (["--windows"], ["--any-log"], ["--log", "product=windows"]):
            windows = mode == ["--windows"]
            fits = size <= (1024 if windows else 256)
            status, hits, _, rows = run(source, line + (end(1) if windows else b""), mode)
            equal(f"{mode} with {size} fields", (status, len(hits), rows[-1]["record_errors"], rows[-1]["complete"]),
                  (0 if fits else 2, int(fits), int(not fits), True))


def windows():
    def routed(name, log, events, wanted, body="EventID|exists: true"):
        lines = b"".join(json.dumps(event).encode() + b"\n" for event in events)
        _, hits, rules, _ = run(field(body, log=log), lines + end(len(events)), ["--windows"])
        equal("windows " + name, [hit["line"] for hit in hits], wanted)
        return rules[0]

    events = [{"Channel": SYSMON, "EventID": 1}, {"Channel": SYSMON, "EventID": 3}, {"Channel": "Security", "EventID": 4688},
              {"Channel": "Security", "EventID": 4624}, {"Channel": "System", "EventID": 1}, {"EventID": 1}]
    routed("category", "{product: windows, category: process_creation}", events, [1, 3])
    routed("no product", "{category: process_creation}", events, [1, 3])
    routed("service", "{product: windows, service: security}", events, [3, 4])
    routed("both", "{product: windows, category: process_creation, service: sysmon}", events, [1])
    routed("audit only", "{product: windows, category: process_creation, service: security}", events, [3])
    for service, wants_sysmon in ((", service: security", False), ("", True)):
        log = "{product: windows, category: process_creation" + service + "}"
        path = folder({"r.yml": field("Image: x", log=log)})
        text = call(["--windows", path], b'{"Channel":"System","EventID":1}\n' + end(1)).stdout
        equal("process sources" + service, (b"Security event 4688" in text, b"Sysmon" in text), (True, wants_sysmon))
    routed("all", "{product: windows}", events, [1, 2, 3, 4, 5, 6])
    routed("case", "{product: Windows, service: Security}", [{"Channel": "SECURITY", "EventID": "1"}], [1])
    equal("other system", routed("linux", "{product: linux, category: process_creation}", events, [])["fate"], "other_log")
    equal("webserver", routed("web", "{category: webserver}", events, [])["fate"], "other_log")
    equal("no record", routed("dns", "{product: windows, service: dns-server}", events, [])["fate"], "no_record")
    for log in ("service: moon", "category: moon", "category: file_access", "category: dns_query, service: security"):
        equal(log, routed(log, "{product: windows, " + log + "}", events, [])["fate"], "refused")
    keys = [{"Channel": SYSMON, "EventID": 12, "EventType": kind} for kind in ("CreateKey", "DeleteKey", "DeleteValue")]
    routed("deleted keys", "{product: windows, category: registry_delete}", keys, [2, 3])
    routed("new keys", "{product: windows, category: registry_add}", keys, [1])
    numbered = [{"Channel": SYSMON, "EventID": n} for n in range(1, 30)]
    for name, wanted in [("network_connection", [3]), ("image_load", [7]), ("file_event", [11]), ("registry_set", [13]),
                         ("registry_event", [12, 13, 14]), ("pipe_created", [17, 18]), ("dns_query", [22])]:
        routed(name, "{product: windows, category: " + name + "}", numbered, wanted)

    logon = {"Channel": "Security", "EventID": 4624, "LogonProcessName": "NtLmSsp "}
    routed("keep trailing space", "{product: windows, service: security}",
           [logon, dict(logon, LogonProcessName="NtLmSsp")], [2], "LogonProcessName: ntlmssp")
    routed("quoted zeros", "{product: windows, category: registry_set}",
           [{"Channel": SYSMON, "EventID": 13, "Details": value} for value in ("00000429", "429", 429)],
           [1], "Details|contains: '00000429'")
    defender = {"Channel": "Microsoft-Windows-Windows Defender/Operational", "EventID": 5007, "New Value": r"HKLM\x"}
    routed("spaces", "{product: windows, service: windefend}", [defender], [1], "NewValue|startswith: HKLM")
    wmi = {"Channel": "Microsoft-Windows-WMI-Activity/Operational", "EventID": 5858, "UserData.Failure.Operation": "Start"}
    routed("user data", "{product: windows, service: wmi}", [wmi], [1], "Operation: Start")
    classic = {"Channel": "Windows PowerShell", "EventID": 400, "Data[0]": "Started", "Data[1]": "HostName=x"}
    routed("data", "{product: windows, category: ps_classic_start}", [classic], [1], "Data|contains|all: [started, HostName=]")
    cleared = {"Channel": "System", "EventID": 104, "UserData.LogFileCleared.Channel": "Setup"}
    marked = {"Channel": "Security", "EventID": 1, "CommandLine": "a_b", "__partial": "true"}
    routed("the mark of evtx is no field", "{product: windows, service: security}", [marked], [], "__partial|exists: true")
    routed("the mark of evtx is no word", "{product: windows, service: security}", [marked], [], "'|all': ['tr', 'ue']")
    done = call(["--windows", folder({"r.yml": field("CommandLine: 'a?b'", log="{product: windows}")})], json.dumps(marked).encode() + b"\n" + end(1))
    equal("an event that is not whole", (done.returncode, b"NOT whole: 1 record, as evtx marked" in done.stdout,
                                         b"NOT whole: 1 of them, see below" in done.stdout,
                                         b"Hits by level: 1 high" in done.stdout), (2, True, True, True))
    quiet = call(["--windows", folder({"r.yml": field("CommandLine: other", log="{product: windows}")})],
                 json.dumps(marked).encode() + b"\n" + end(1))
    equal("no all-clear for a partial event", (quiet.returncode, b"No rule hit." in quiet.stdout), (2, False))
    hidden = {"Channel": "Security", "EventID": 1, "CommandLine": "a_b", "__hidden": "true", "__source": "covered"}
    for name in ("__hidden|exists: true", "__source: covered"):
        routed("where an event was is no field", "{product: windows, service: security}", [hidden], [], name)
    routed("where an event was is no word", "{product: windows, service: security}", [hidden], [], "'|all': [cover, tru]")
    old = {"Channel": "Security", "EventID": 1, "CommandLine": "a_b", "__source": "slack"}
    routed("where an old event was is no word", "{product: windows, service: security}", [old], [], "'|re|i': '^(slack|extra|covered|carved)$'")
    path = folder({"r.yml": field("CommandLine: 'a?b'", log="{product: windows}")})
    plain = {key: value for key, value in marked.items() if key != "__partial"}
    for events, partial, count in (([hidden, plain], False, 1), ([dict(hidden, __partial="true"), hidden], True, 2), ([plain], False, 0), ([marked], True, 0), ([old], False, 0)):
        lines = b"".join(json.dumps(event).encode() + b"\n" for event in events) + end(len(events))
        text = call(["--windows", path], lines).stdout.decode()
        equal("hidden events", (f"  HIDDEN: {count} record" in text, f"HIDDEN in the log: {count} of them, see below" in text,
                                "HIDDEN, line 1\n" in text, "NOT whole: 1 of them" in text), (count > 0, count > 0, count > 0, partial))
        summary = json.loads(call(["--windows", "--json", path], lines).stderr.splitlines()[-1])
        equal("hidden events counted", (summary["hidden"], summary["partial"], summary["complete"]), (count, int(partial), True))
        equal("damage sets the input error bit", summary["status"], 2 if partial else 0)
    done = call(["--windows", folder({"r.yml": field("CommandLine: 'a?b'", log="{product: windows}")})], json.dumps(plain).encode() + b"\n" + end(1))
    equal("an event that is whole", b"NOT whole" in done.stdout, False)
    routed("cleared log", "{product: windows, service: system}", [cleared], [1], "Channel: Setup")
    extra = {"UserData.Other.Channel": "Other", **cleared}
    routed("cleared before aliases", "{product: windows, service: system}",
           [extra, dict(reversed(list(extra.items())))], [1, 2], "Channel: Setup")
    routed("cleared null", "{product: windows, service: system}",
           [{**extra, "UserData.LogFileCleared.Channel": None}], [1], "Channel: null, Channel|exists: true")

    process = {"Channel": "Security", "EventID": 4688, "NewProcessName": r"C:\a.exe", "ParentProcessName": r"C:\b.exe",
               "CommandLine": "", "MandatoryLabel": "S-1-16-12288", "ProcessId": "0x1"}
    creation = "{product: windows, category: process_creation}"
    routed("4688", creation, [process], [1], r"Image: 'C:\a.exe', ParentImage: 'C:\b.exe', IntegrityLevel: S-1-16-12288")
    typed = dict(process, **{"File Size": 42, "Enabled": False, "Opt": None})
    routed("4688 fields", creation, [typed], [1], "FileSize: 42, Enabled: false, Opt|exists: true, EventID: 4688")
    routed("4688 present null", creation, [typed], [], "Opt|exists: false")
    routed("4688 words", creation, [typed, dict(typed, EventID="4688")], [2], "'|re': '^4688$'")
    named = dict(process, Image="explicit")
    routed("4688 existing name", creation, [named, dict(reversed(list(named.items())))], [1, 2], "Image: explicit")
    routed("4688 as it is", "{product: windows, service: security}", [process], [1], r"NewProcessName: 'C:\a.exe'")
    for body, fate, missing in [("OriginalFileName: a.exe", "could_not_hit", ["OriginalFileName"]),
                                ("CommandLine|contains: evil", "could_not_hit", ["CommandLine"]),
                                (r"Image: 'C:\c.exe', CommandLine: ''", "ran", ["CommandLine"]),
                                ("ProcessId: '0x1'", "could_not_hit", ["ProcessId"])]:
        told = routed(body, creation, [process], [], body)
        equal(body, (told["fate"], told["missing"]), (fate, missing))


def authors():
    # First refusals in historical Windows rule revisions, plus routing and value errors.
    source = "title: Demo\nlogsource:\n    product: windows\n    service: security\ndetection:\n    pick:\n        F: 'x'\n    condition: pick\n"
    mistakes = [
        ("title:", "reference:", 1, "references"),
        ("    condition", "     condition", 8, "align"),
        ("condition: pick", "condition: pik", 8, "unknown selection pik"),
        ("F: 'x'", "F: 'x'\n        F: 'z'", 8, "duplicate key"),
        ("service: security", "description: local", 4, "definition"),
        ("F: 'x'", "F|contain: 'x'", 7, "unsupported modifier contain"),
        ("condition: pick", "condition: 1 of pick", 8, "pick*"),
        ("F: 'x'", "F|all: ['x']", 7, "remove |all"),
        ("F: 'x'", "F: 'x' junk", 7, "extra text"),
        ("F: 'x'", "F: 'x", 7, "closing quote"),
        ("service: security", "service: nowhere", 4, "unknown Windows service nowhere"),
        ("service: security", "category: file_access", 4, "--kernel-file ID=file_access"),
        ("F: 'x'", "F|contains: 00000429", 7, "'00000429'"),
        ("F: 'x'", "F|expand: '%site%'", 7, "replace the placeholder"),
    ]
    # Include a good document in front. All reported lines must be file-relative.
    files = {f"case{i}.yml": source + "---\n" + source.replace(old, new)
             for i, (old, new, _, _) in enumerate(mistakes)}
    path = folder(files)
    lines = b'{"Channel":"Security","F":"x"}\n' + end(1)
    human = call(["--windows", path], lines)
    data = call(["--windows", "--json", path], lines)
    equal("author status", (human.returncode, data.returncode), (1, 1))
    rejected = {r["source"]: r for r in map(json.loads, data.stderr.splitlines()) if r.get("fate") == "refused"}
    equal("one refusal per file", len(rejected), len(files))
    for i, (_, _, line, suggestion) in enumerate(mistakes):
        name = str(path / f"case{i}.yml") + "#2"
        row = rejected[name]
        equal(f"location {i}", row["line"], 9 + line)
        equal(f"guidance {i} in {row['reason']}", suggestion in row["reason"], True)
        location = f"{name}:{9 + line}:{row['column']}: {row['reason']}"
        equal(f"author sees {location}", location in human.stdout.decode(), True)


def kernel_file():
    access = "{product: windows, category: file_access}"
    rename = "{product: windows, category: file_rename}"
    rules = "---\n".join([field("FileName|endswith: .txt", log=access, title="Read"),
                         field("TargetFilename|endswith: .txt", log=rename, title="Rename")])
    event = dict(Provider_Name="Microsoft-Windows-Kernel-File", EventID=60100,
                 FileName="a.txt", TargetFilename="b.txt", Channel="Lab")
    events = [event, dict(event, EventID="60101"), dict(event, EventID=60102),
              dict(event, EventID=60103), dict(event, Provider_Name="Other"),
              dict(event, FileName="a.csv"), dict(event, EventID=60101, TargetFilename="b.csv"),
              dict(event, EventID=True), dict(event, EventID="060100"), dict(event, EventID=None),
              {"EventID": 60100, "FileName": "a.txt", "UserData.X.Provider_Name": event["Provider_Name"]},
              {"Provider_Name": event["Provider_Name"], "FileName": "a.txt"},
              dict(event, EventID=60101, Provider_Name="Other")]
    lines = b"".join(json.dumps(e).encode() + b"\n" for e in events) + end(len(events))
    mode = ["--windows", "--kernel-file", "60100=file_access", "--kernel-file", "60101=file_rename",
            "--kernel-file", "60102=file_access"]
    status, hits, rows, _ = run(rules, lines, mode)
    equal("trace routing", [(h["title"], h["line"]) for h in hits], [("Read", 1), ("Rename", 2), ("Read", 3)])
    equal("trace records", (status, [r["records"] for r in rows]), (0, [3, 2]))
    status, _, rows, _ = run(rules, lines, mode[:3])
    equal("no rename IDs", (status, [r["fate"] for r in rows]), (1, ["ran", "refused"]))
    status, _, rows, _ = run(rules, lines, ["--windows"])
    equal("no default mapping", (status, [r["fate"] for r in rows]), (3, ["refused", "refused"]))
    status, _, rows, _ = run(rules, b'{"Channel":"Security","EventID":60100}\n' + end(1), mode)
    equal("other provider", (status, [r["fate"] for r in rows]), (2, ["no_record", "no_record"]))
    restricted = field("FileName|exists: true", log="{product: windows, category: file_access, service: security}")
    equal("keep service constraint", run(restricted, lines, mode)[2][0]["fate"], "no_record")
    edge = ["--windows", "--kernel-file", "0=file_access", "--kernel-file", "65535=file_rename"]
    pairs = [dict(event, EventID=i) for i in (0, "65535", "65535 ", "0", 65535)]
    data = b"".join(json.dumps(e).encode() + b"\n" for e in pairs) + end(len(pairs))
    status, hits, rows, _ = run(rules, data, edge)
    equal("trace ID limits", [(h["title"], h["line"]) for h in hits],
          [("Read", 1), ("Rename", 2), ("Read", 4), ("Rename", 5)])
    for bad in ["60100=file_rename", "60101=file_rename", "01=file_access", "+1=file_access", "65536=file_access",
                "1=file_event", "1", "=", "x=file_access", "-1=file_rename"]:
        done = call([*mode, "--kernel-file", bad, folder({"test.yml": rules})], lines)
        equal(f"bad mapping {bad}", (done.returncode, b"--kernel-file" in done.stderr), (2, True))
    equal("mapping on another log", call(["--any-log", *mode[1:], "x"], lines).returncode, 2)


def trace_values():
    """Run the same field tests through each mapped category and its opposite."""
    mode = ["--windows", "--kernel-file", "20=file_access", "--kernel-file", "21=file_rename"]
    tests = [
        ("F: Alpha", [{"F": "aLPHA"}, {"F": "alpha "}, {"f": "Alpha"}], [1]),
        ("F|cased: Alpha", [{"F": "Alpha"}, {"F": "alpha"}], [1]),
        (r"F: 'A?*\*'", [{"F": "ab*"}, {"F": "ABC*"}, {"F": "a*"}, {"F": "ab"}], [1, 2]),
        ("F: null", [{}, {"F": None}, {"F": ""}, {"F": "null"}], [1, 2]),
        ("F: ''", [{}, {"F": None}, {"F": ""}, {"F": " "}], [3]),
        ("F|exists: false", [{}, {"F": None}, {"F": ""}], [1]),
        ("F|contains|all: [left, right]", [{"F": "RIGHTleft"}, {"F": "left"}, {"F": "right"}], [1]),
        ("F: 42", [{"F": 42}, {"F": "42"}, {"F": "042"}], [1, 2]),
        ("F: '4?'", [{"F": 42}, {"F": "42"}, {"F": 4}, {"F": None}], [1, 2]),
        ("F: 'true'", [{"F": True}, {"F": False}, {"F": "TRUE"}], [1, 3]),
        ("FileSize: 42", [{"File Size": 42}, {"File Size": "42"}, {"File Size": 42, "FileSize": 5}], [1, 2]),
        ("Flag|exists: true", [{"UserData.Op.Flag": None}, {"UserData.Op.Flag": False}, {}], [1, 2]),
    ]
    for op, category in enumerate(("file_access", "file_rename")):
        log = "{product: windows, category: " + category + "}"
        for body, values, expected in tests:
            base = dict(Provider_Name="Microsoft-Windows-Kernel-File", Channel="Lab")
            events = [dict(base, EventID=i, **v) for i in (20 + op, str(21 - op)) for v in values]
            data = b"".join(json.dumps(e).encode() + b"\n" for e in events) + end(len(events))
            status, hits, rows, _ = run(field(body, log=log), data, mode)
            equal(category + " " + body, (status, rows[0].get("records"), [h["line"] for h in hits]),
                  (0, len(values), expected))


def could():
    """A rule said to be unable to hit must not hit, whatever the fields that were there had held."""
    parts = ["F: x", "F: ''", "F: 1", "F: null", "F|exists: true", "F|contains: x", "F: '*'", "F|fieldref: G", "G: y"]
    values = [None, "", "x", "xyz", 1]
    for part, other in itertools.product(parts, parts):
        for condition in ("s and t", "s and not t", "not s and not t", "s or t"):
            source = (f"title: T\nlogsource: {{product: test}}\ndetection:\n  s: {{{part}}}\n  t: {{{other}}}\n"
                      f"  condition: {condition}\n")
            _, hits, rules, _ = run(source, b'{"G":"y"}\n{"F":"","G":"q"}\n')
            if rules[0]["fate"] == "could_not_hit":
                events = [{"F": f, "G": g} for f in ("",) for g in values] + [{"G": g} for g in values]
                _, hits, _, _ = run(source, b"".join(json.dumps(e).encode() + b"\n" for e in events))
                equal(f"{part}, {other}, {condition}", hits, [])


def logs():
    source = "---\n".join(field("F: x", log="{" + log + "}", title=log.replace(": ", " ")) for log in (
        "product: linux", "product: linux, service: auditd", "product: linux, category: file_event", "service: auditd",
        "product: windows, service: security"))
    status, hits, rules, _ = run(source, b'{"F":"x"}\n', ["--log", "product=linux,service=auditd"])
    equal("--log", (status, [hit["rule"] for hit in hits]), (0, [1, 2, 4]))
    equal("--log, the others", [row["fate"] for row in rules], ["ran", "ran", "other_log", "ran", "other_log"])
    good = folder({"r.yml": field("F: x")})
    for arguments in ([good], ["--windows"], ["--windows", "--any-log", good], ["--log", "linux", good], ["--log"],
                      ["--log", "product=", good], ["--colour", "--any-log", good]):
        done = call(arguments, b'{"F":"x"}\n')
        equal(f"wrong call {arguments}", (done.returncode, done.stdout, done.stderr[:12]), (2, b"", b"sigma-hits: "))
    equal("--version", call(["--version"], b"").stdout, b"sigma-hits 0.3.1\n")


def files():
    path = folder({"a.yml": field("F: x"), "b.yaml": field("F|new: x"), "notes.txt": "not a rule", ".hidden.yml": "x",
                   "sub/c.yml": field("F: z")})
    (path / "link.yml").symlink_to(path / "a.yml")
    (path / "round").symlink_to(path)
    (path / "empty").mkdir()
    done = call(["--any-log", "--json", path, path / "missing.yml", path / "notes.txt"], b'{"F":"x"}\n')
    account = [json.loads(line) for line in done.stderr.splitlines()]
    told = {pathlib.Path(row["source"]).name: row.get("reason", row["fate"]) for row in account if row["kind"] == "rule"}
    equal("files", {name: told[name] for name in ("a.yml", "c.yml", "link.yml", "round", "missing.yml")},
          {"a.yml": "ran", "c.yml": "ran", "link.yml": "symbolic link", "round": "symbolic link",
           "missing.yml": "missing or unreadable path"})
    equal("files: count", (len(told), account[-1]["left_out_files"], done.returncode), (7, 2, 1))
    path = folder({"ok.yml": field("F: x"), ".hidden/rule.yml": field("F: x")})
    with open(os.fsencode(path) + b"/\xff.yml", "wb") as bad:
        bad.write(b"x")
    with open(os.fsencode(path) + b"/\xff.txt", "wb") as bad:
        bad.write(b"x")
    done = call(["--any-log", "--json", path], b'{"F":"x"}\n')
    summary = json.loads(done.stderr.splitlines()[-1])
    equal("bad name beside a rule", (done.returncode, summary["refused"], summary["hits"], summary["left_out_files"]),
          (1, 2, 1, 1))
    equal("explain hidden entries", b"hidden" in call(["--help"], b"").stdout, True)
    huge = call(["--any-log", folder({"huge.yml": "x" * (4 * 1024 * 1024 + 1)})], b"{}\n")
    equal("huge rule", (huge.returncode, b"exceeds 4 MiB" in huge.stdout), (3, True))
    done = run("---\n".join([field("F: 1"), "title: [broken\n", field("F: 2")]), b'{}\n{"F":2}\n')
    equal("a broken document between two", (done[0], [hit["rule"] for hit in done[1]], len(done[2])), (1, [3], 3))
    source = ("\ufeff---\r" + (field("F: 1") + "---\n" + field("F: 2")).replace("\n", "\r"))
    equal("line ends", [hit["rule"] for hit in run(source, b'{"F":2}')[1]], [2])

    missing = "title: First\nlogsource: {product: test}\ndetection:\n  s: {F: x}\n  condition:"
    for suffix in ("", "\n", "\n---\n" + field("F: x")):
        row = run(missing + suffix, b'{"F":"x"}\n')[2][0]
        equal("missing condition", (row["line"], row["column"]), (5, 3))
    for title, column in (("", 1), (" ''", 8), (' ""', 8)):
        row = run("title:" + title + "\n# note\n" + field("F: x").split("\n", 1)[1], b"{}\n")[2][0]
        equal("empty title", (row["line"], row["column"]), (1, column))


def streams():
    status, hits, _, account = run(field("F: 1"), b'{"F":1}\n' * 257 + b'[]\n{"F":1}')
    equal("stream", (status, [hit["line"] for hit in hits]), (2, [*range(1, 258), 259]))
    huge = b'{"F":"' + b"x" * (4 * 1024 * 1024) + b'"}\n{"F":1}'
    status, hits, _, _ = run(field("F: 1"), huge)
    equal("huge line", (status, [hit["line"] for hit in hits]), (2, [2]))
    path = folder({"r.yml": field("F: x")})
    done = call(["--any-log", path], b"")
    equal("nothing to read", (done.returncode, b"There was no record" in done.stdout), (2, True))
    done = call(["--windows", path], b'{"F":"x"}\n' + end(1))
    equal("no rule for it", (done.returncode, b"No rule here could run on these records" in done.stdout), (2, True))
    for mode in (["--any-log"], ["--log", "product=test"]):
        done = call([*mode, path], b'{"F":"z"}\n{"F":')
        equal("unreadable record " + mode[0], (done.returncode, b"No rule hit." in done.stdout), (2, False))
    general = folder({"r.yml": field("F: x", log="{product: windows}")})
    data = b'{"F":"x","Channel":"System"}\n' + end(1)
    done = call(["--windows", general], data)
    equal("a general rule still sees it",
          (b"Records with no log-specific rule: 1" in done.stdout, b"Hits by level: 1 high" in done.stdout), (True, True))
    command = [PROGRAM, "--windows", "--json", general]
    descriptor = os.open(general, os.O_RDONLY)
    try:
        done = subprocess.run(command, stdin=descriptor, capture_output=True)
    finally:
        os.close(descriptor)
    summary = json.loads(done.stderr.splitlines()[-1])
    equal("read error before EOF", (done.returncode, summary.get("io_error"), b"evtx_error" in done.stderr),
          (2, "input read failed", False))
    with open("/dev/full", "wb") as full:
        done = subprocess.run(command, input=data, stdout=full, stderr=subprocess.PIPE)
        summary = json.loads(done.stderr.splitlines()[-1])
        equal("full disk before end line", (done.returncode, summary["complete"], summary["hits"],
              b"evtx_error" in done.stderr, "output" in summary.get("io_error", "")), (2, False, 1, False, True))
        for flag in ("--help", "-h", "--version"):
            equal("full disk " + flag, subprocess.run([PROGRAM, flag], stdout=full).returncode, 2)
        for more in ([], ["--json"]):
            done = subprocess.run([PROGRAM, "--any-log", *more, path], input=b'{"F":"x"}\n', stdout=full, stderr=subprocess.DEVNULL)
            equal("full disk", done.returncode, 2)
    raw = b'{ "F" : "\\u0058", "z":"\xc3\xa9" }'
    done = call(["--any-log", "--json", path], raw)
    equal("the record as it came", raw in done.stdout, True)


def report():
    event = {"Channel": "Security", "EventID": 4624, "Computer": "PC\x1b[2J\u202e1", "EventRecordID": "5\n6", "F": "x",
             "TimeCreated_SystemTime": "2026-12-26T01:02:03.4567890Z", "__file": "Security\x9b.evtx"}
    other = dict(event, TimeCreated_SystemTime="2026-12-25T01:02:03.4567890Z", Computer="PC2", F="z")
    log = "{product: windows, service: security}"
    rules = "---\n".join([
        field("F: x", log=log, title='"Bad\\e[31m thing"'), field("F: [x, z]", log=log, title="Worse", level="critical"),
        field("G: x", log=log), field("F|re: '('", log=log), field("F: x", log="{product: windows, service: system}"),
        field("F: x", log="{product: linux}")])
    path = folder({"rules.yml": rules})
    lines = b"".join(json.dumps(e).encode() + b"\n" for e in (event, other, dict(event, Channel="Setup"))) + b"junk\n"
    done = call(["--windows", path], lines + end(4))
    text = done.stdout.decode()
    equal("report: status", (done.returncode, done.stderr), (3, b""))
    equal("report: escapes", [c for c in text if c != "\n" and (ord(c) < 32 or 126 < ord(c))], [])
    for wanted in ("critical  Worse\n          2 records, 2026-12-25 01:02:03 to 2026-12-26 01:02:03\n"
                   "          first: PC2, Security?.evtx, record 5?6, line 2\n",
                   "high      Bad?[31m thing\n          1 record, 2026-12-26 01:02:03\n",
                   "Hits by level: 1 critical, 1 high\n", "Records: 3 read, 2026-12-25 01:02:03 to 2026-12-26 01:02:03 UTC\n",
                   "NOT read: line 4: ", "Rules: 6\n  2 ran", "1 had NO RECORD of their log here, 1 of them critical or high\n"
                   "        1  windows/system: System\n", "1 COULD NOT HIT", "        1  G\n", "1 REFUSED, which did not run",
                   "        1  regular expression at byte 1: missing closing parenthesis\n", "1 not for Windows", "        1  linux\n",
                   "Records with no log-specific rule: 1\n        1  Setup\n"):
        equal("report: " + wanted + "in\n" + text, wanted in text, True)
    equal("report: the worst first", text.index("Worse") < text.index("Bad?"), True)
    quiet = call(["--windows", folder({"r.yml": field("F: nothing", log=log)})], lines[: lines.index(b"\n") + 1] + end(1))
    equal("report: no hit", (quiet.returncode, b"No rule hit. That a rule didn't hit doesn't mean" in quiet.stdout), (0, True))


def regression():
    creation = "{product: windows, category: process_creation}"
    event = {"EventID": 4688, "Channel": "Security"}
    for source, target in (("NewProcessName", "Image"), ("ParentProcessName", "ParentImage"),
                           ("MandatoryLabel", "IntegrityLevel"), ("SubjectLogonId", "LogonId")):
        values = {**event, source: "from source", target: "explicit"}
        lines = b"".join(json.dumps(e).encode() + b"\n" for e in (values, dict(reversed(list(values.items())))))
        match = field(f"{source}: from source, {target}: explicit", log=creation)
        equal("collision " + target, [h["line"] for h in run(match, lines + end(2), ["--windows"])[1]], [1, 2])

    typed = rule("{EventID: 4688}\n  t: ['4688']", condition="s and not t", log=creation)
    lines = b"".join(json.dumps(e).encode() + b"\n" for e in (event, dict(event, EventID="4688")))
    equal("numeric ID excluded from words", [h["line"] for h in run(typed, lines + end(2), ["--windows"])[1]], [1])

    cleared = {"Channel": "System", "EventID": 104, "UserData.Other.Chan nel": "Other",
               "UserData.LogFileCleared.Channel": "Application"}
    lines = b"".join(json.dumps(dict(p)).encode() + b"\n" for p in itertools.permutations(cleared.items()))
    selections = "---\n".join(field("Channel: Application", log="{product: windows, service: " + service + "}")
                                for service in ("system", "application"))
    _, hits, rules, _ = run(selections, lines + end(24), ["--windows"])
    equal("route before selecting the cleared channel", [(h["rule"], h["line"]) for h in hits],
          [(1, n) for n in range(1, 25)])
    equal("cleared log does not change service", rules[1]["fate"], "no_record")

    path = folder({"r.yml": field("EventID: 4688", log="{product: windows, category: process_creation, service: security}")})
    event = {"Channel": SYSMON, "EventID": 1}
    text = call(["--windows", path], json.dumps(event).encode() + b"\n" + end(1))
    equal("do not suggest the excluded log", (text.returncode, b"Sysmon/Operational event 1" in text.stdout), (2, False))

    case("negated all", field("F|all: ['0', '-0']", condition="not s"),
         b'{"F":0}\n{"F":-0}\n{"F":"0"}\n{"F":"-0"}\n', [3, 4])
    bad = "title: One\nlogsource: {product: test}\ndetection:\n  s: {F: x}\n  condition:\n"
    status, hits, rules, _ = run(field("F: a") + "---\n" + bad + "---\n" + field("F: x"), b'{"F":"x"}\n')
    equal("bad middle rule", (status, rules[1]["line"], [hit["rule"] for hit in hits]), (1, 12, [3]))
    for level, expected in (("HIGH", "no level"), ("info", "no level"), ("informational", "info")):
        source = field("F|unknown: x", log="{product: linux}") + "---\n" + field("F: x", log="{product: windows}", level=level)
        status, hits, rules, _ = run(source, b'{"F":"x"}\n' + end(1), ["--windows"])
        equal("level " + level, (status, rules[0]["fate"], [h["level"] for h in hits]), (0, "other_log", [expected]))


def dates():
    path = folder({"r.yml": field("F: x", log="{product: windows}")})

    def check(times, first, span, missing=0):
        events = [{"F": "x", **({"TimeCreated_SystemTime": t} if t else {})} for t in times]
        data = b"".join(json.dumps(e).encode() + b"\n" for e in events) + end(len(events))
        done = call(["--windows", path], data)
        text = done.stdout.decode()
        label = "first dated" if 0 < missing < len(times) else "first"
        equal(f"dates {times}", (done.returncode, f"{label}: line {first}\n" in text,
              f"Without a usable time: {missing}" in text), (0, True, missing > 0))
        equal(f"interval {times}", f"{span} UTC" in text if span else " UTC" not in text, True)
        raw = call(["--windows", "--json", path], data)
        equal("dates preserved", [json.loads(row)["record"] for row in raw.stdout.splitlines()], events)

    check(["2026-01-01T11:00:00+02:00", "2026-01-01T10:00:00Z"], 1, "2026-01-01 09:00:00 to 2026-01-01 10:00:00")
    check(["2026-01-01T00:05:00+00:30", None, "2025-12-31T23:47:00-01:30"], 1,
          "2025-12-31 23:35:00 to 2026-01-01 01:17:00", 1)
    check([None, "2024-03-01T00:00:00+01:00"], 2, "2024-02-29 23:00:00 to 2024-02-29 23:00:00", 1)
    check(["2025-02-29T00:00:00Z", "bad", None, "2026-01-01T11:00:00+14:01"], 1, None, 4)
    for earlier, later in [("", ".5"), (".2", ".25"), (".100", ".1"), (".0000001", ".0000002")]:
        check(["2026-01-01T12:30:00" + f + "Z" for f in (earlier, later)], 1,
              "2026-01-01 12:30:00 to 2026-01-01 12:30:00")


def cost():
    """What a log of a stranger can cost: a new channel in each record, and a long record that fulfils many rules."""
    path = folder({"r.yml": field("F: x", log="{product: windows, service: security}")})
    channels = [f"C{i}" for i in range(60000)] + ["C7", "C59999"]
    lines = b"".join(b'{"Channel":"%s"}\n' % name.encode() for name in channels)
    before = resource.getrusage(resource.RUSAGE_CHILDREN).ru_utime
    done = call(["--windows", "--json", path], lines + end(len(channels)))
    took = resource.getrusage(resource.RUSAGE_CHILDREN).ru_utime - before
    counts = [(row["channel"], row["records"]) for row in map(json.loads, done.stderr.splitlines()) if row["kind"] == "no_rule"]
    equal("many channels", counts == [(name, 1 + (name in channels[-2:])) for name in channels[:-2]], True)
    # It takes 0.1 s. A search from the first channel each time took 2.
    equal("many channels in a second", took < 1, True)

    # A flush in the middle of one record must leave its final hits
    # in order and must not leak them into the next record.
    raw = b'{"F":"x","G":"' + b"y" * 400000 + b'"}'
    source = "---\n".join(field("F: x") for _ in range(4))
    status, hits, _, _ = run(source, raw + b'\n{"F":"x"}\n')
    equal("across flush", (status, [(h["line"], h["rule"]) for h in hits]),
          (0, list(itertools.product((1, 2), range(1, 5)))))

    path = folder({"r.yml": source})
    with open("/dev/full", "wb") as full:
        done = subprocess.run([PROGRAM, "--any-log", "--json", path], input=raw + b'\n{"F":"x"}\n',
                              stdout=full, stderr=subprocess.PIPE)
    rows = [json.loads(line) for line in done.stderr.splitlines()]
    equal("failed flush counts all matches of the first record", (done.returncode, rows[-1]["lines"], rows[-1]["hits"],
          [r["hits"] for r in rows if r["kind"] == "rule"]), (2, 1, 4, [1, 1, 1, 1]))

    # All hits together are 900 MB.
    path = folder({"r.yml": "---\n".join(field("F: x") for _ in range(300))})
    raw = b'{"F":"x","G":"' + b"y" * 3000000 + b'"}'
    with subprocess.Popen([PROGRAM, "--any-log", "--json", path], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as child:
        resource.prlimit(child.pid, resource.RLIMIT_AS, (300 << 20, 300 << 20))
        child.stdin.write(raw + b"\n")
        child.stdin.close()
        hits = 0
        for hit in child.stdout:
            hits += 1
            equal("a held hit", hit.endswith(b'"record":' + raw + b"}\n") and b'"rule":%d,' % hits in hit, True)
    equal("many hits of one record in 300 MiB", (hits, child.returncode), (300, 0))


for part in (reading, meaning, expressions, random_expressions, refused, seam, widths, windows, kernel_file, trace_values, authors, could, logs, files, streams, report, dates, regression, cost):
    section = part.__name__
    part()
print(checks, "checks of the program")
