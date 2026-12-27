"""A relative invocation must still select the checkout containing each script."""

import os
from pathlib import Path
import shutil
import subprocess
import tempfile

with tempfile.TemporaryDirectory() as name:
    base = Path(name)
    here, other = base / "here", base / "elsewhere"
    # Stop the packaging script at its first check. No build or release is run.
    tools = base / "bin"
    tools.mkdir()
    probe = tools / "git"
    probe.write_text('#!/bin/sh\npwd >&2\necho dirty\n')
    probe.chmod(0o755)
    for root in (here, other):
        (root / "tools").mkdir(parents=True)
        (root / "tests/refused").mkdir(parents=True)
        (root / "third_party/coilson").mkdir(parents=True)
        (root / "third_party/coilson/LICENSE").write_text(str(root))
    env = {**os.environ, "CDPATH": str(other), "PATH": str(tools) + ":" + os.environ["PATH"], "RATTLE_BUILD": "/bin/false"}
    for script in ("tools/release.sh", "tools/licenses.sh", "tests/refused/run.sh"):
        shutil.copyfile(Path(__file__).parents[1] / script, here / script)
        run = subprocess.run(["bash", script, "0.0", "/bin/false"], cwd=here, env=env, capture_output=True)
        assert run.returncode and os.fsencode(other) not in run.stdout + run.stderr, (script, run)
        if script != "tests/refused/run.sh":
            assert os.fsencode(here) in run.stdout + run.stderr, (script, run)
