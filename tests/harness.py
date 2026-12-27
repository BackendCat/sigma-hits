"""Negative controls for the comparison scripts, using only invented inputs."""

import contextlib
import io
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
from unittest.mock import patch

import yaml

tests = Path(__file__).resolve().parent


def joint(shift):
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        rule = root / "rules/r.yml"
        rule.parent.mkdir()
        rule.write_text("id: example\n")
        info = root / "regression_data/info.yml"
        info.parent.mkdir()
        info.write_text("rule_metadata:\n- id: example\n" + "type: evtx\n  match_count: 1\n  path: a.evtx\n" * 400)

        def fake(command, **kwargs):
            if command[0] == "reader":
                return subprocess.CompletedProcess(command, 0, b'{"A":1}\n{"A":2}\n{"__end":"evtx","records":2,"status":0}\n')
            combined = command[-1] != rule
            runs = 400 if combined else 1
            lines = [3 * i + 1 for i in range(runs)]
            if combined:
                lines[-1] += shift
            hits = "".join(json.dumps({"source": str(rule), "line": n}) + "\n" for n in lines)
            status = json.dumps({"kind": "summary", "complete": True, "end_lines": runs})
            return subprocess.CompletedProcess(command, int(combined), hits.encode(), status.encode())

        script = str(tests / "sigmahq.py")
        with patch.object(sys, "argv", [script, folder, "reader"]), patch.object(subprocess, "run", fake):
            with contextlib.redirect_stdout(io.StringIO()):
                try:
                    runpy.run_path(script, run_name="__main__")
                except SystemExit as error:
                    return error.code
                return 0


assert joint(0) == 0
assert joint(1) == 1

from damage import tree_with_space

for data, wanted in [(b"a:\n  \tvalue\n", b"{1:ap5:value}"),
                     (b"a:\n  -\tvalue\n", b"{1:a[p5:value]}"),
                     (b"a:\n  - \tvalue\n", b"{1:a[p5:value]}"),
                     (b"a:\n  -\tvalue\nb: [\n", None),
                     (b'a: "a\tb"\nb: [\n', None)]:
    try:
        yaml.compose(data, Loader=yaml.CBaseLoader)
    except yaml.YAMLError as error:
        assert tree_with_space(data, error) == wanted
    else:
        raise AssertionError(data)
