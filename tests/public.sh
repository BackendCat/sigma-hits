#!/bin/bash
# Store only the original inputs. Verify again after every cache restore.
set -euo pipefail
unset CDPATH
mkdir -p .cache/public
cd .cache/public
get() {
  local digest=$1 file=$2 url=$3
  if [[ ! -f $file ]]; then
    curl -qfsSL --retry 4 --max-time 90 "$url" -o "$file.part"
    echo "$digest  $file.part" | sha256sum --check --quiet
    mv "$file.part" "$file"
  else
    echo "$digest  $file" | sha256sum --check --quiet
  fi
}
get e072d8be52883261ec0b576f650fb9f197970f8ab6dc56eab7800791e67e7aaa taxonomy.md \
  https://raw.githubusercontent.com/SigmaHQ/sigma-specification/0c857d07da0e71eaaab2d667b3cce6f2c8469578/specification/sigma-appendix-taxonomy.md
get a1d853d6f269f0fdc5d5e3da054794c3cbd012f293e4d59b01b1b46febab9cf7 sigma.tar.gz \
  https://codeload.github.com/SigmaHQ/sigma/tar.gz/7e5653f
