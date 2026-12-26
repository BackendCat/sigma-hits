"""Runs the program on small rules and records, and looks at hits, account, status and report.

Usage: program.py. SIGMA_HITS names another program than the one that Bazel built.
"""

import base64
import itertools
import json
import os
import pathlib
import re
import subprocess
import tempfile

PROGRAM = os.environ.get("SIGMA_HITS", "bazel-bin/cli/sigma_hits")
FOLDER = tempfile.TemporaryDirectory()
checks = 0


def equal(name, got, wanted):
    global checks
    checks += 1
    if got != wanted:
        raise SystemExit(f"{name}: got {got!r}, not {wanted!r}")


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
    assert account[-1]["hits"] == len(hits) == sum(row.get("hits", 0) for row in rules)
    # A rule that hit is never among those that could not.
    assert all(row["fate"] == "ran" for row in rules if row.get("hits")), rules
    return done.returncode, hits, rules, account


def case(name, source, lines, wanted, errors=(), reason=None):
    status, hits, rules, account = run(source, lines)
    equal(name, [hit["line"] for hit in hits], wanted)
    equal(name + ": bad records", [row["line"] for row in account if row["kind"] == "record_error"], list(errors))
    if reason is not None:
        equal(name + ": refused", (rules[0]["fate"], reason in rules[0]["reason"]), ("refused", True))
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
    case("signed zero", field("F: -0"), b'{"F":0}\n{"F":-0}\n{"F":"-0"}\n{"F":"0"}\n', [1, 2, 4])
    for flags in ("re", "re|i", "re|m", "re|s", "re|i|m|s"):
        case(flags, field("F|" + flags + ": '^x$'"), xs, [], reason="regular expression")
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
        ("F: 7", [{"F": "7"}, {"F": 7}, {"F": 70}, {"F": "x7"}], [1, 1, 0, 0]),
        ("F: '7'", [{"F": "7"}, {"F": 7}, {"F": 70}], [1, 1, 0]),
        ("F: '07'", [{"F": "07"}, {"F": 7}], [1, 0]),
        ("F|contains|all: [one, two]", [{"F": "one"}, {"F": "two.One"}], [0, 1]),
        ("F|windash: '-k'", [{"F": c + "K"} for c in "-/\u2013\u2014\u2015x"], [1, 1, 1, 1, 1, 0]),
        ("F|endswith: 'ab'", [{"F": "abc"}, {"F": "cab"}], [0, 1]),
        ("F|startswith: 'ab'", [{"F": "abc"}, {"F": "cab"}], [1, 0]),
        ("F: '*'", [{"F": ""}, {"F": None}, {"F": 2}, {}], [1, 0, 0, 0]),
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


def refused():
    for body in ("F|unknown: 2", "F|all: [a]", "F: [null, x]", "'|all': [cat]", "'|new': [cat, dog]", "F|contains: 4",
                 "F: []", "F|startswith|contains: x", "F|exists: 'true'", "F: {a: b}"):
        case("refused " + body, field(body), b"{}\n", [], reason="")
    for condition in ("missing", "1 of nowhere*", "s or", "s extra", "2 of them", ""):
        case("condition " + condition, field("F: 1", condition=condition), b"{}\n", [], reason="")


SYSMON = "Microsoft-Windows-Sysmon/Operational"


def windows():
    def routed(name, log, events, wanted, body="EventID|exists: true"):
        lines = b"".join(json.dumps(event).encode() + b"\n" for event in events)
        _, hits, rules, _ = run(field(body, log=log), lines, ["--windows"])
        equal("windows " + name, [hit["line"] for hit in hits], wanted)
        return rules[0]

    events = [{"Channel": SYSMON, "EventID": 1}, {"Channel": SYSMON, "EventID": 3}, {"Channel": "Security", "EventID": 4688},
              {"Channel": "Security", "EventID": 4624}, {"Channel": "System", "EventID": 1}, {"EventID": 1}]
    routed("category", "{product: windows, category: process_creation}", events, [1, 3])
    routed("no product", "{category: process_creation}", events, [1, 3])
    routed("service", "{product: windows, service: security}", events, [3, 4])
    routed("both", "{product: windows, category: process_creation, service: sysmon}", events, [1])
    routed("audit only", "{product: windows, category: process_creation, service: security}", events, [3])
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
    done = call(["--windows", folder({"r.yml": field("CommandLine: 'a?b'", log="{product: windows}")})], json.dumps(marked).encode())
    equal("an event that is not whole", (done.returncode, b"NOT whole: 1 record, as evtx marked" in done.stdout,
                                         b"Hits by level: 1 high" in done.stdout), (0, True, True))
    routed("cleared log", "{product: windows, service: system}", [cleared], [1], "Channel: Setup")

    process = {"Channel": "Security", "EventID": 4688, "NewProcessName": r"C:\a.exe", "ParentProcessName": r"C:\b.exe",
               "CommandLine": "", "MandatoryLabel": "S-1-16-12288", "ProcessId": "0x1"}
    creation = "{product: windows, category: process_creation}"
    routed("4688", creation, [process], [1], r"Image: 'C:\a.exe', ParentImage: 'C:\b.exe', IntegrityLevel: S-1-16-12288")
    routed("4688 as it is", "{product: windows, service: security}", [process], [1], r"NewProcessName: 'C:\a.exe'")
    for body, fate, missing in [("OriginalFileName: a.exe", "could_not_hit", ["OriginalFileName"]),
                                ("CommandLine|contains: evil", "could_not_hit", ["CommandLine"]),
                                (r"Image: 'C:\c.exe', CommandLine: ''", "ran", ["CommandLine"]),
                                ("ProcessId: '0x1'", "could_not_hit", ["ProcessId"])]:
        told = routed(body, creation, [process], [], body)
        equal(body, (told["fate"], told["missing"]), (fate, missing))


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
    equal("--version", call(["--version"], b"").stdout[:11], b"sigma-hits ")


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
    huge = call(["--any-log", folder({"huge.yml": "x" * (4 * 1024 * 1024 + 1)})], b"{}\n")
    equal("huge rule", (huge.returncode, b"exceeds 4 MiB" in huge.stdout), (3, True))
    done = run("---\n".join([field("F: 1"), "title: [broken\n", field("F: 2")]), b'{}\n{"F":2}\n')
    equal("a broken document between two", (done[0], [hit["rule"] for hit in done[1]], len(done[2])), (1, [3], 3))
    source = ("\ufeff---\r" + (field("F: 1") + "---\n" + field("F: 2")).replace("\n", "\r"))
    equal("line ends", [hit["rule"] for hit in run(source, b'{"F":2}')[1]], [2])


def streams():
    status, hits, _, account = run(field("F: 1"), b'{"F":1}\n' * 257 + b'[]\n{"F":1}')
    equal("stream", (status, [hit["line"] for hit in hits]), (2, [*range(1, 258), 259]))
    huge = b'{"F":"' + b"x" * (4 * 1024 * 1024) + b'"}\n{"F":1}'
    status, hits, _, _ = run(field("F: 1"), huge)
    equal("huge line", (status, [hit["line"] for hit in hits]), (2, [2]))
    path = folder({"r.yml": field("F: x")})
    done = call(["--any-log", path], b"")
    equal("nothing to read", (done.returncode, b"There was no record" in done.stdout), (2, True))
    done = call(["--windows", path], b'{"F":"x"}\n')
    equal("no rule for it", (done.returncode, b"No rule here could run on these records" in done.stdout), (2, True))
    with open("/dev/full", "wb") as full:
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
        field("G: x", log=log), field("F|re: x", log=log), field("F: x", log="{product: windows, service: system}"),
        field("F: x", log="{product: linux}")])
    path = folder({"rules.yml": rules})
    lines = b"".join(json.dumps(e).encode() + b"\n" for e in (event, other, dict(event, Channel="Setup"))) + b"junk\n"
    done = call(["--windows", path], lines)
    text = done.stdout.decode()
    equal("report: status", (done.returncode, done.stderr), (3, b""))
    equal("report: escapes", [c for c in text if c != "\n" and (ord(c) < 32 or 126 < ord(c))], [])
    for wanted in ("critical  Worse\n          2 records, 2026-12-25 01:02:03 to 2026-12-26 01:02:03\n"
                   "          first: PC2, Security?.evtx, record 5?6, line 2\n",
                   "high      Bad?[31m thing\n          1 record, 2026-12-26 01:02:03\n",
                   "Hits by level: 1 critical, 1 high\n", "Records: 3 read, 2026-12-25 01:02:03 to 2026-12-26 01:02:03 UTC\n",
                   "NOT read: line 4: ", "Rules: 6\n  2 ran", "1 had NO RECORD of their log here, 1 of them critical or high\n"
                   "        1  windows/system: System\n", "1 COULD NOT HIT", "        1  G\n", "1 REFUSED, which did not run",
                   "        1  regular expression\n", "1 not for Windows", "        1  linux\n",
                   "Records from logs that no rule here is for: 1\n        1  Setup\n"):
        equal("report: " + wanted + "in\n" + text, wanted in text, True)
    equal("report: the worst first", text.index("Worse") < text.index("Bad?"), True)
    quiet = call(["--windows", folder({"r.yml": field("F: nothing", log=log)})], lines[: lines.index(b"\n") + 1])
    equal("report: no hit", (quiet.returncode, b"No rule hit. That a rule didn't hit doesn't mean" in quiet.stdout), (0, True))


for part in (reading, meaning, refused, windows, could, logs, files, streams, report):
    part()
print(checks, "checks of the program")
