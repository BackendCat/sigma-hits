"""Start a second fault check while the first is building. No compiler is needed."""

import os
from pathlib import Path
import shutil
import subprocess
import tempfile

with tempfile.TemporaryDirectory() as folder:
    root = Path(folder)
    driver = root / "tests/refused/run.sh"
    driver.parent.mkdir(parents=True)
    shutil.copyfile(Path(__file__).with_name("run.sh"), driver)
    for name in (".", "src", "specs", "proofs", "cli", "document", "grammar", "projection", "rules", "strict"):
        (root / name).mkdir(exist_ok=True)
        (root / name / "BUILD.bazel").touch()

    # Each mock build deliberately fails before the first patch.
    (root / "check.sh").write_text("""set -eu
work=${1#*//}
work=${work%/cli:sigma_hits}
touch "$work/first"
RATTLE_BUILD=/bin/false bash "$PWD/tests/refused/run.sh" 2>/dev/null || :
test -f "$work/first" && echo intact
exit 1
""")
    run = subprocess.run(["bash", driver], env=os.environ | {"RATTLE_BUILD": "bash check.sh"}, capture_output=True)
    assert run.returncode == 1 and b"intact" in run.stderr, run
    assert not list(driver.parent.glob("work*"))
