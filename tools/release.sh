#!/bin/bash
# Makes the file of a release in `.scratch/release/`: an archive with the program and all licences. Beside it lies its
# SHA-256. This publishes nothing.
# Usage: tools/release.sh VERSION [PROGRAM]
# PROGRAM is what a build with all proofs made. Without it, that build is done first.
set -euo pipefail
unset CDPATH

cd "$(dirname "$0")/.."
version=$1
if [[ -n $(git status --porcelain) ]]; then
  echo "there are changes without a commit, so nobody could make the same release" >&2
  exit 1
fi
if [[ $# -lt 2 ]]; then
  bazel build //cli:sigma_hits
fi
program=${2:-bazel-bin/cli/sigma_hits}
if [[ $(file -bL "$program") != *static* ]]; then
  echo "$program needs libraries of the system" >&2
  exit 1
fi
if [[ $("$program" --version) != "sigma-hits $version" ]]; then
  echo "$program is another version" >&2
  exit 1
fi

name=sigma-hits-$version-linux-x86_64
out=.scratch/release
rm -rf "${out:?}/${name:?}"
mkdir -p "$out/$name"
install -m 755 "$program" "$out/$name/sigma-hits"
tools/licenses.sh > "$out/$name/LICENSES-OF-OTHERS.txt"
install -m 644 LICENSE "$out/$name/"

committed=$(git log -1 --format=%ct)

cd $out
# Two runs give the same archive.
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$committed" -c "$name" | gzip -n9 > "$name.tar.gz"
rm -rf "${name:?}"
sha256sum "$name.tar.gz" | tee "$name.tar.gz.sha256"
