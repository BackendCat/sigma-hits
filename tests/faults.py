"""Each changed copy must fail a behavioral assertion in its named test."""

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
FAULTS = [
    ("case", "model", "folded = ch.casefold()", "folded = ch", "Meaning.test_profile"),
    ("escaped star", "model", "tokens.append(symbol(text[i], view))",
     'tokens.append(MANY if text[i] == "*" else symbol(text[i], view))', "Meaning.test_escaping"),
    ("one scalar", "model", "tokens.append(ONE)", "tokens.append(MANY)", "Meaning.test_escaping"),
    ("all as any", "reader", 'Op.AND if "all" in mods else Op.OR', "Op.OR", "Meaning.test_profile"),
    ("map as any", "reader", "combine(Op.AND, (attribute", "combine(Op.OR, (attribute",
     "Meaning.test_specification"),
    ("missing as null", "model", "packet.append(0)", "packet.extend((1, 1, 0))", "Meaning.test_profile"),
    ("number as text", "reader", "return int(text)", "return text", "Meaning.test_profile"),
    ("hidden name", "condition", 'if not name.startswith("_")', "if True", "Meaning.test_condition"),
    ("ignored modifier", "reader", "if unknown:", "if False:", "Command.test_account"),
    ("replaced duplicate", "reader", "if name in out:", "if False:", "Meaning.test_refusal"),
    ("reversed suffix", "model", "Pattern.SUFFIX, (False, True)", "Pattern.PREFIX, (False, True)",
     "Meaning.test_profile"),
    ("metadata keyword", "model", "k not in PROVENANCE and ", "", "Meaning.test_profile"),
]


def check(folder):
    (folder / ".cache").mkdir()
    (folder / ".cache/judge").symlink_to(ROOT / ".cache/judge")
    shutil.copy2(ROOT / "sigma-oracle", folder / "sigma-check")
    for name in ("adapter", "tests"):
        shutil.copytree(ROOT / name, folder / name, ignore=shutil.ignore_patterns("__pycache__"))

    for fault, module, original, change, case in FAULTS:
        path = folder / "adapter" / f"{module}.py"
        source = path.read_text()
        assert source.count(original) == 1, fault
        path.write_text(source.replace(original, change))
        env = dict(os.environ, PYTHONPATH=str(folder), PYTHONDONTWRITEBYTECODE="1")
        run = subprocess.run([sys.executable, "tests/test_sigma.py", case], cwd=folder,
                             env=env, capture_output=True, timeout=20)
        path.write_text(source)
        trace = run.stderr.decode()
        if run.returncode != 1 or "AssertionError" not in trace or "ERROR:" in trace:
            raise AssertionError((fault, trace[:1200]))
        print("caught", fault, case)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir=sys.argv[1]) as scratch:
        check(Path(scratch))
