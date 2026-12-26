from array import array
import io
import itertools
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from adapter.command import parse
from adapter.model import Projection, Refusal
from adapter.reader import read_rule
from adapter.stream import judge, worker

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
HEADER = "title: Toy\nlogsource: {product: test}\ndetection:\n"


def source(body, condition="selection"):
    if not body.startswith("["):
        body = "{" + body + "}"
    return HEADER + f"  selection: {body}\n  condition: {condition}\n"


def evaluate(text, events):
    projection = Projection()
    program = projection.encode(read_rule(text.encode(), "test").tree)
    packet = array("I", [len(events)])
    for event in events:
        packet.extend(projection.record(event))
    with worker([program]) as process:
        return [bool(row) for row in judge(process, 1, packet)]


class Meaning(unittest.TestCase):
    def test_shared_oracles(self):
        probes = (HERE / "probes.tsv").read_text().splitlines()
        answers = (HERE / "answers.tsv").read_text().splitlines()
        agreed = differences = unsupported = 0
        for i, (probe, answer) in enumerate(zip(probes, answers, strict=True), 1):
            body, event, *conditions = probe.split("\t")
            number, left, right = answer.split("\t")
            self.assertEqual(int(number), i)
            if left != right and {left, right} == {"True", "False"}:
                differences += 1
            if left != right or left not in ("True", "False"):
                continue
            with self.subTest(probe=i):
                if "|cidr" in body or "|base64offset" in body:
                    with self.assertRaises(Refusal):
                        evaluate(source(body, *conditions), [json.loads(event)])
                    unsupported += 1
                    continue
                self.assertEqual(evaluate(source(body, *conditions), [json.loads(event)]), [left == "True"])
                agreed += 1
        self.assertEqual((agreed, differences, unsupported), (32, 14, 2))

    def test_specification(self):
        # Sigma v2.1.0, Lists, Maps, Special Field Values and String Wildcard.
        examples = [
            ("EventLog: Security, EventID: [517, 1102]", {"EventLog": "security", "EventID": 1102}, True),
            ("EventLog: Security, EventID: [517, 1102]", {"EventID": 517}, False),
            ("[EVILSERVICE, 'svchost.exe -n evil']", {"Message": "EvilService"}, True),
            (r"[{Image|endswith: '\\example.exe'}, {Description|contains: 'Test executable'}]",
             {"Image": r"folder\example.exe"}, True),
            ("F: 'prog?.exe'", {"F": "progA.exe"}, True),
            ("F: 'antivirus_V*.exe'", {"F": "antivirus_V21.2.1.exe"}, True),
        ]
        for body, event, expected in examples:
            with self.subTest(body=body):
                self.assertEqual(evaluate(source(body), [event]), [expected])
        rule = HEADER + """  selection_main: {FieldA: something}
  selection_empty1: {FieldB: ''}
  selection_empty2: {FieldB: null}
  condition: selection_main and 1 of selection_empty*
"""
        events = [{"FieldA": "something", "FieldB": x} for x in ("", None, "X")]
        self.assertEqual(evaluate(rule, events + [{"FieldA": "something"}]), [True, True, False, False])

    def test_escaping(self):
        self.assertEqual(evaluate(source("F: 'a?b'"), [{"F": "ab"}, {"F": "axxb"}]), [False, False])
        for token in ["*", "?"]:
            literal = "F: 'a" + chr(92) + token + "b'"
            self.assertEqual(evaluate(source(literal), [{"F": "axb"}, {"F": "axxb"}]), [False, False])
        for body, text in [(r"'a\*b'", "a*b"), (r"'a\?b'", "a?b"), (r"'a\\*'", "a\\z"),
                           (r"'a\\\*'", "a\\*"), (r"'a\\\\'", "a\\\\"), (r"'a\b'", "a\\b"),
                           ("'a''b'", "a'b"), ("'a?b'", "a\nb"), ("'a?b'", "a\U0001f33bb")]:
            with self.subTest(body=body):
                self.assertEqual(evaluate(source("F: " + body), [{"F": text}, {"F": "-"}]), [True, False])

    def test_glob_table_against_independent_language(self):
        strings = ["".join(x) for n in range(5) for x in itertools.product("ab", repeat=n)]
        patterns = ["".join(p) for n in range(5) for p in itertools.product("ab*?", repeat=n)]
        projection = Projection()
        programs = [projection.encode(read_rule(source(f"F: '{p}'").encode(), "test").tree) for p in patterns]
        packet = array("I", [len(strings)])
        for text in strings:
            packet.extend(projection.record({"F": text}))
        with worker(programs) as process:
            rows = judge(process, len(programs), packet)
        for text, row in zip(strings, rows, strict=True):
            wanted = [i for i, p in enumerate(patterns)
                      if re.fullmatch(p.replace("*", ".*").replace("?", "."), text)]
            self.assertEqual(row, wanted, text)

    def test_profile(self):
        cases = [
            ("'|all': [cat, dog]", [{"F": "cats"}, {"F": "Cat", "G": "dog"}, {"G": "dogcat"}],
             [False, True, True]),
            ("F: 127.0.0.1", [{"F": "127.0.0.1"}], [True]),
            ("F: 'Foo'", [{"F": "fOo"}, {"f": "Foo"}], [True, False]),
            ("F|cased: 'Foo'", [{"F": "foo"}, {"F": "Foo"}], [False, True]),
            ("F|exists: true", [{}, {"F": None}, {"F": ""}], [False, True, True]),
            ("F|exists: false", [{}, {"F": None}], [True, False]),
            ("F: null", [{}, {"F": ""}, {"F": None}], [False, False, True]),
            ("F: ''", [{}, {"F": ""}, {"F": None}], [False, True, False]),
            ("F: true", [{"F": 1}, {"F": True}], [False, True]),
            ("EventID: 7", [{"EventID": "7"}, {"EventID": 7}], [False, True]),
            ("F|contains|all: [one, two]", [{"F": "one"}, {"F": "two.One"}], [False, True]),
            ("F|all: [a, b]", [{"F": "a"}], [False]),
            ("F|windash: '-k'", [{"F": c+"K"} for c in "-/\u2013\u2014\u2015"], [True]*5),
            ("F|endswith: 'ab'", [{"F": "abc"}, {"F": "cab"}], [False, True]),
            ("F|startswith: 'ab'", [{"F": "abc"}, {"F": "cab"}], [True, False]),
            ("[cat]", [{"Message": "bobcat"}, {"cat": "dog"}, {"__file": "cat"}], [True, False, False]),
            ("F: '*'", [{"F": ""}, {"F": None}, {"F": 2}, {}], [True, False, False, False]),
        ]
        for body, events, expected in cases:
            with self.subTest(body=body):
                self.assertEqual(evaluate(source(body), events), expected)

    def test_condition(self):
        choices = HEADER + """  a: {A: 1}
  b: {B: 2}
  c: {C: 3}
  _hidden: {D: 4}
  condition: """
        events = [{"A": 1, "C": 3}, {"B": 2}, {"D": 4}, {"A": 1, "B": 2, "C": 3}]
        for condition, want in [("a or b and not c", [1,1,0,1]), ("(a or b) and not c", [0,1,0,0]),
                                ("1 of *", [1,1,0,1]), ("_hidden", [0,0,1,0]),
                                ("1 of them", [1,1,0,1]), ("all of them", [0,0,0,1]),
                                ("not (a and (b or c))", [0,1,1,0]), ("[a, b]", [1,1,0,1])]:
            with self.subTest(condition=condition):
                self.assertEqual(evaluate(choices + condition, events), want)

    def test_refusal(self):
        for body in ("F|re: '^a'", "F|unknown: 2", "F|all: [a]", "F: [null, x]", "F: x, F: z",
                     "F: 01", "F: 0xA1", "F: 1e-9", "F: 12:25",
                     "'|all': [cat]", "'|new': [cat, dog]",
                     "F: &v a, G: *v", "F: !!str 42", "F|contains: 4", "F: []",
                     "F|startswith|contains: x", "F: 1.2", "F|exists: 'true'", "F: {a: b}"):
            with self.subTest(body=body), self.assertRaises(Refusal):
                read_rule(source(body).encode(), "bad")
        for condition in ("missing", "1 of nowhere*", "selection or", "selection extra", "2 of them", ""):
            with self.subTest(condition=condition), self.assertRaises(Refusal):
                read_rule(source("F: 1", condition).encode(), "bad")

    def test_invalid_record(self):
        for line in (b'{"F":1,"F":2}', b'{"F":[]}', b"null", b"{}", b'{"F":NaN}', b'{"F":1.2}',
                     b'{"F":"\\ud800"}', b"\xff"):
            if line == b"{}":
                self.assertEqual(parse(line), {})
                continue
            with self.subTest(line=line), self.assertRaises(ValueError):
                parse(line)


class Command(unittest.TestCase):
    def run_check(self, rules, lines, repeat=1):
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as directory:
            path = Path(directory) / "test.yml"
            path.write_text(rules)
            run = subprocess.run([ROOT / "sigma-check", *([directory] * repeat)], timeout=15,
                                 input=lines, capture_output=True)
        errors = [json.loads(raw) for raw in run.stderr.splitlines()]
        self.assertEqual(errors[-1]["kind"], "summary")
        return run.returncode, [json.loads(raw) for raw in run.stdout.splitlines()], errors

    def test_account(self):
        rules = "---\n".join([source("F: x"), source("F|novel: y"), source("F: x")])
        status, hits, errors = self.run_check(rules, b'{}\n{"F":"X"}\n', 2)
        self.assertEqual(status, 1)
        self.assertEqual([h["occurrence"] for h in hits], [1, 3, 4, 6])
        self.assertEqual([h["line"] for h in hits], [2]*4)
        self.assertEqual([e["occurrence"] for e in errors[:-1]], [2, 5])
        self.assertEqual(errors[0]["title"], "Toy")
        self.assertIn("novel", errors[0]["reason"])
        self.assertEqual(errors[-1]["comparisons"], 8)

    def test_stream_recovers(self):
        lines = b'{"F":1}\n' * 257 + b'[]\n{"F":1}'
        status, hits, errors = self.run_check(source("F: 1"), lines)
        self.assertEqual(status, 2)
        self.assertEqual([h["line"] for h in hits], list(range(1, 258)) + [259])
        self.assertEqual(errors[0]["line"], 258)
        self.assertEqual(errors[-1]["records"], 258)

    def test_broken_document(self):
        rules = "---\n".join([source("F: 1"), "title: [broken\n", source("F: 2")])
        status, hits, errors = self.run_check(rules, b'{}\n{"F":2}\ninvalid\n')
        self.assertEqual(status, 3)
        self.assertEqual([x["occurrence"] for x in hits], [3])
        self.assertEqual(errors[-1]["inputs"], 3)
        self.assertEqual(errors[-1]["record_errors"], 1)

    def test_all_refused(self):
        status, hits, errors = self.run_check(source("F|re: 're'"), b'{"F":"re"}\n')
        self.assertEqual((status, hits), (1, []))
        self.assertEqual(errors[-1]["records"], 1)
        self.assertEqual(errors[-1]["comparisons"], 0)
        self.assertIn("re", errors[0]["reason"])

    def test_document_boundaries(self):
        rules = "\ufeff---\r" + (source("F: 1") + "---\n" + source("F: 2")).replace("\n", "\r")
        status, hits, errors = self.run_check(rules, b'{"F":2}')
        self.assertEqual((status, errors[-1]["accepted"]), (0, 2))
        self.assertEqual(hits[0]["occurrence"], 2)
        status, hits, errors = self.run_check("%YAML 1.1\n---\n" + source("F: 1"), b'{"F":1}')
        self.assertEqual((status, hits, errors[-1]["inputs"]), (1, [], 1))
        self.assertIn("directive", errors[0]["reason"])

    def test_broken_worker(self):
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as directory:
            path = Path(directory)
            (path / "rules.yml").write_text(source("F: 1"))
            with patch("adapter.stream.WORKER", path / "missing"), \
                    patch("sys.argv", ["sigma-check", directory]), patch("sys.stderr", io.StringIO()) as errors:
                from adapter.command import main
                self.assertEqual(main(), 2)
                self.assertTrue(json.loads(errors.getvalue().splitlines()[-1])["incomplete"])

        with self.assertRaisesRegex(OSError, "partition order"):
            with worker([], [], [1]):
                self.fail("accepted a wrong refusal index")
        with worker([]) as process:
            with self.assertRaisesRegex(OSError, "incomplete rule evaluation"):
                judge(process, 1, array("I", [1, 0, 0]))

    def test_size_limits(self):
        huge = "x" * (4 * 1024 * 1024 + 1)
        status, hits, errors = self.run_check(huge, b"{}\n")
        self.assertEqual((status, hits, errors[-1]["refused"]), (1, [], 1))
        status, hits, errors = self.run_check(source("F: 1"), huge.encode() + b'\n{"F":1}')
        self.assertEqual((status, errors[-1]["record_errors"]), (2, 1))
        self.assertEqual(hits[0]["line"], 2)

    def test_inputs(self):
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as directory:
            path = Path(directory)
            (path / "empty").mkdir()
            (path / "rules.txt").write_text(source("F: 1").replace("title:", "id: repeated\ntitle:"))
            (path / "link").symlink_to(path)
            run = subprocess.run([ROOT / "sigma-check", directory, path / "missing", path / "rules.txt"],
                                 input=b'{"F":1}', capture_output=True, timeout=15)
        self.assertEqual(run.returncode, 1)
        errors = [json.loads(raw) for raw in run.stderr.splitlines()]
        self.assertEqual([e["occurrence"] for e in errors[:-1]], [1, 2, 4])
        hits = [json.loads(raw) for raw in run.stdout.splitlines()]
        self.assertEqual([h["id"] for h in hits], ["repeated"] * 2)
        self.assertEqual([h["occurrence"] for h in hits], [3, 5])

    def test_evtx(self):
        record = dict(EventID=7, EventRecordID="45", __id="1", __offset="4608", __file="toy.evtx")
        status, hits, errors = self.run_check(source("EventID: 7, EventRecordID: '45'"), json.dumps(record).encode())
        self.assertEqual(status, 0)
        self.assertEqual(hits[0]["record"], record)
        self.assertEqual(errors[-1]["hits"], 1)


if __name__ == "__main__":
    unittest.main()
