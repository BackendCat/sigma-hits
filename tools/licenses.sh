#!/bin/bash
# Prints the licences of all code by others that the built program contains.
# Rattle's library is linked into each program. Not every part of it is in this one, but all its licences are given, since
# that is simpler to keep true than a choice.
set -euo pipefail
unset CDPATH

cd "$(dirname "$0")/.."
upstream=.cache/upstream

echo "The program is under the MIT license, in the file LICENSE beside this one."
echo "It contains code by others, under the licenses below: coilson, a reader of JSON, and Rattle's library."

# The same text often lies in several folders.
declare -A printed
print() {
  hash=$(sha256sum < "$2")
  printf '\n%s\n%s\n\n' "$(printf '=%.0s' {1..80})" "$1"
  if [[ -n ${printed[$hash]:-} ]]; then
    echo "The same text as for ${printed[$hash]}."
    return
  fi
  printed[$hash]=$1
  cat "$2"
}
print "coilson, https://github.com/iluebbe/coilson" third_party/coilson/LICENSE
print "coilson: NOTICE" third_party/coilson/NOTICE
print "Rattle, https://github.com/anthropics/rattle" $upstream/LICENSE
print "Rattle: NOTICE" $upstream/NOTICE
print "Rattle: rattle/NOTICE" $upstream/rattle/NOTICE
find $upstream/rattle/library $upstream/rattle/third_party/{bumpalo,crossbeam,fdlibm,flume,rustix} -type f \
  -path '*/third_party/*' ! -name '*.rt' \
  \( -iname '*license' -o -iname 'license*' -o -iname 'copying*' -o -iname 'copyright*' -o -iname 'notice*' \) -print0 | LC_ALL=C sort -z |
  while IFS= read -r -d '' file; do
    print "Rattle: ${file#"$upstream/"}" "$file"
  done
