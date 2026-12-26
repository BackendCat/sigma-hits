"""Build independent single changes in scratch. Require a failed proof or assertion."""

from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
JOB = "proof-sigma2"
TARGET = "@sigma//cli:sigma_check"
FAULTS = [
    ("comment", "grammar/src/lib.rt", "((x == 35) && (end < i))", "(x == 35)", "lex"),
    ("decoded name", "strict/src/lib.rt", "name.len() == key.len()", "name.len() != key.len()", "fresh"),
    ("duplicate", "grammar/src/lib.rt", "k.len() == key.len()", "k.len() != key.len()", "seen"),
    ("fold", "grammar/src/lib.rt", "fold && (0 < n)", "fold && (1 < n)", "folded"),
    ("hex", "grammar/src/lib.rt", "acc * 16", "acc * 15", "digit"),
    ("ambiguous", "rules/src/atom.rt", '"yes" | "no"', '"yes" | "never"', ""),
    ("pair", "rules/src/text.rt", "'?' => tokens.push(ONE)", "'?' => star(&mut tokens)", ""),
    ("metadata", "projection/src/lib.rt", '"__id"', '"__other"', "reserved"),
    ("missing", "cli/src/main.rt", "self.seen[i] = true", "self.seen[i] = false", ""),
    ("record", "projection/src/lib.rt", "text.len() <= 128", "text.len() <= 129", "acceptable"),
    ("cidr", "rules/src/transform.rt", "prefix.truncate(n + 1)", "prefix.truncate(n)", ""),
    ("offset", "rules/src/transform.rt", "[0usize, 4, 2]", "[0usize, 4, 4]", ""),
]


def build(folder, log):
    with log.open("wb") as output:
        return subprocess.run(["timeout", "600", "./podbuild.sh", JOB, f"sigma={folder}",
                               "--", "build", TARGET], stdout=output, stderr=subprocess.STDOUT).returncode


def run(scratch):
    work = scratch / "mutant"
    work.mkdir()
    archive = subprocess.check_output(["git", "-C", ROOT, "archive", "HEAD"], timeout=15)
    subprocess.run(["tar", "-xf", "-", "-C", work], input=archive, check=True, timeout=15)
    host = subprocess.check_output(["./host.sh", JOB], timeout=20, text=True).strip()
    cli = scratch / "changed"
    caught = 0
    for name, file, old, new, goal in FAULTS:
        path = work / file
        source = path.read_text()
        assert source.count(old) == 1, name
        path.write_text(source.replace(old, new))
        log = scratch / (name + ".log")
        status = build(work, log)
        path.write_text(source)
        if goal:
            trace = log.read_text()
            assert status == 1 and f"\x60{goal}\x60 has goals" in trace, trace[-500:]
            print("proof rejected", name, goal)
        else:
            assert status == 0, log.read_text()[-500:]
            remote = f"{host}:/root/jobs/{JOB}/ws/bazel-bin/external/sigma+/cli/sigma_check"
            subprocess.run(["rsync", "-aL", "-e", f"ssh -F {Path.cwd()}/ssh_config",
                            remote, cli], check=True, timeout=60)
            test = subprocess.run([sys.executable, ROOT / "tests/reader_cases.py", scratch, cli],
                                  capture_output=True, text=True, timeout=60)
            assert test.returncode == 1 and "AssertionError" in test.stderr, (name, test.stderr)
            case = {"missing": "comments", "ambiguous": "ambiguous no"}.get(name, name)
            assert case in test.stderr.splitlines()[-1], (name, test.stderr)
            print("test rejected", name, case)
        caught += 1
    print("caught", caught)


if __name__ == "__main__":
    folder = Path(sys.argv[1])
    try:
        run(folder)
    finally:
        assert build(ROOT, folder / "normal.log") == 0
