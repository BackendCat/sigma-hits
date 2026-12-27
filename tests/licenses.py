"""Check release notices using a tiny upstream tree. Run with python3 tests/licenses.py."""

import os
from pathlib import Path
import shutil
import subprocess
import tempfile

with tempfile.TemporaryDirectory() as folder:
    root = Path(folder)
    script = root / "tools/licenses.sh"
    script.parent.mkdir()
    shutil.copyfile(Path(__file__).parents[1] / "tools/licenses.sh", script)
    for name in ("third_party/coilson/LICENSE", "third_party/coilson/NOTICE", ".cache/upstream/LICENSE",
                 ".cache/upstream/NOTICE", ".cache/upstream/rattle/NOTICE"):
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(name + "\n")
    upstream = root / ".cache/upstream/rattle"
    (upstream / "library").mkdir()
    parts = upstream / "third_party"
    for name in ("bumpalo", "crossbeam", "fdlibm", "flume", "rustix"):
        (parts / name).mkdir(parents=True)
    (parts / "bumpalo/LICENSE").write_text("example terms\n")
    assert b"example terms" in subprocess.check_output(["bash", script])
    sort = root / "sort"
    sort.write_text("#!/bin/sh\nexit 7\n")
    sort.chmod(0o755)
    broken = subprocess.run(["bash", script], env={**os.environ, "PATH": folder + ":" + os.environ["PATH"]},
                            capture_output=True)
    assert broken.returncode != 0, broken.returncode
    (parts / "flume").rmdir()
    missing = subprocess.run(["bash", script], capture_output=True)
    assert missing.returncode != 0 and b"flume" in missing.stderr, missing
