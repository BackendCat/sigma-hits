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

    # The unmodified test passes. Only its result in the patched copy differs.
    marker = driver.parent / "work/owner"
    marker.parent.mkdir()
    marker.write_text("keep")
    (root / "cli/BUILD.bazel").write_text("plain\n")
    patch = driver.parent / "tests/a-partial-event-looks-whole.patch"
    patch.parent.mkdir()
    patch.write_text("--- a/cli/BUILD.bazel\n+++ b/cli/BUILD.bazel\n@@ -1 +1 @@\n-plain\n+changed\n")
    for failure, expected in (("raise FileNotFoundError('fixture missing')", 1),
                              ("raise SystemExit('CHECK cost: unrelated')", 1),
                              ("raise SystemExit('CHECK windows: an event that is not whole')", 0)):
        (root / "tests/program.py").write_text(
            "from pathlib import Path\n"
            "if next(Path('tests/refused').glob('work.*/cli/BUILD.bazel')).read_text().strip() == 'changed':\n"
            f"    {failure}\n")
        run = subprocess.run(["bash", driver, patch], env=os.environ | {"RATTLE_BUILD": "/bin/true"}, capture_output=True)
        assert run.returncode == expected and (b"found:" in run.stdout) == (expected == 0), run
        assert marker.read_text() == "keep" and not list(driver.parent.glob("work.*"))
