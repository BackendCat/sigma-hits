"""Runs the commands of README.md and docs/json.md without its downloads, and compares the output that the README shows. Needs jq.

Usage: readme.py SIGMA EVTX, where SIGMA is a checkout of github.com/SigmaHQ/sigma at 7e5653f, and EVTX the program that reads the logs.
"""

import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
PROGRAM = pathlib.Path(os.environ.get("SIGMA_HITS", ROOT / "bazel-bin/cli/sigma_hits")).resolve()
LOG = "regression_data/rules/windows/process_creation/proc_creation_win_certutil_download"


def block(page, name):
    return re.search(rf"<!-- {name} -->\n```\w+\n(.*?)```\n", (ROOT / page).read_text(), re.DOTALL)[1]


def shell(script, folder, given=""):
    return subprocess.run(["bash", "-o", "pipefail", "-c", script], cwd=folder, input=given, capture_output=True, text=True,
                          env=os.environ | {"PATH": f"{folder}/bin:{os.environ['PATH']}"})


sigma, evtx = [pathlib.Path(path).resolve() for path in sys.argv[1:]]
with tempfile.TemporaryDirectory() as name:
    folder = pathlib.Path(name)
    (folder / "bin").mkdir()
    (folder / "bin/sigma-hits").symlink_to(PROGRAM)
    (folder / "bin/evtx").symlink_to(evtx)
    (folder / "sigma").symlink_to(sigma)
    (folder / "Logs").mkdir()
    [log] = (sigma / LOG).glob("*.evtx")
    shutil.copy(log, folder / "Logs/Sysmon.evtx")

    call, shown = re.fullmatch(r"\$ (.*?\n)(.*)\.\.\.\n", block("README.md", "output of the next script"), re.DOTALL).groups()
    last = block("README.md", "script").splitlines(keepends=True)[-1].lstrip(" \t")
    assert last == call, f"README.md shows {call!r} but the install script ends with {last!r}"
    done = shell(call, folder)
    assert done.returncode == 1, done
    assert done.stdout.startswith(shown), f"README.md shows this, and it isn't so:\n{shown}\n{done.stdout}"

    done = shell(block("README.md", "timeline"), folder)
    assert done.stdout.count("\n") == 1 and "certutil" in done.stdout and "2025-10-25T17:02:36" in done.stdout, done
    summary = json.loads((folder / "rules.jsonl").read_text().splitlines()[-1])
    assert summary["kind"] == "summary"
    assert f"because {summary['refused']} rules were refused" in (ROOT / "README.md").read_text(), summary

    # The same with an event that tries to steer the terminal.
    hit = {"level": "high", "title": "T", "author": "Demo", "record": {"TimeCreated_SystemTime": "2026", "CommandLine": "a\x1b[2J\x9b\u202eb"}}
    done = shell(re.search(r"jq .*(?= \| sort)", block("README.md", "timeline"), re.DOTALL)[0], folder, json.dumps(hit))
    assert done.stdout == "2026\tT\tDemo\ta?[2J??b\n", done

    hit.update(level="no level", source="rule.yml")
    done = shell(re.search(r"jq .*(?= \| sort)", block("README.md", "timeline"), re.DOTALL)[0], folder, json.dumps(hit))
    assert done.returncode and "rule.yml" in done.stderr, done

    done = shell(block("docs/meaning.md", "trace example"), folder)
    assert done.returncode == 0 and [json.loads(line)["line"] for line in done.stdout.splitlines()] == [1], done
    row, other, summary = map(json.loads, done.stderr.splitlines())
    assert other["kind"] == "no_rule" and other["records"] == 1, done
    assert row["records"] == 1 and summary["complete"] and summary["hits"] == 1, done

    nested = {"a": {"b": [1.5, None], "c": False}, "d": "x", "e": 7, "f": {}}
    done = shell(block("docs/json.md", "flatten"), folder, json.dumps(nested))
    assert json.loads(done.stdout) == {"a.b.0": "1.5", "a.b.1": None, "a.c": False, "d": "x", "e": "7"}, done

    # A later good object must not turn an ambiguous path into a successful run.
    rows = [{"ok": "first"}, {"a.b": 1, "a": {"b": 2}}, {"ok": "last"}]
    done = shell(block("docs/json.md", "flatten"), folder, "\n".join(map(json.dumps, rows)))
    assert done.returncode and "duplicate path" in done.stderr, done
    assert list(map(json.loads, done.stdout.splitlines())) == rows[:1], done
print("the commands and the output are as shown")
