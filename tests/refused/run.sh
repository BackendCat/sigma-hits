#!/bin/bash
# Plants one bug after another in a copy of the code. Each patch in `proofs/` has to be refused by the proved build, and each
# in `tests/` has to build and then make `tests/program.py` fail. The copy as it is has to pass, or that would say nothing.
# Usage: tests/refused/run.sh [PATCH...]
# RATTLE_BUILD is the command that builds a label, and MODULE goes before the label if another workspace builds it. PROGRAMS is
# then where that workspace puts what it builds of this one.
set -euo pipefail
unset CDPATH
cd "$(dirname "$0")/../.."

build=${RATTLE_BUILD:-bazel build --noshow_progress}
work=$(mktemp -d tests/refused/work.XXXXXXXX)
program=${PROGRAMS:-bazel-bin}/$work/cli/sigma_hits
log=$(mktemp)
trap 'rm -rf "$log" "${work:?}"' EXIT

copy() {
  rm -rf "${work:?}"
  mkdir "$work"
  cp -r BUILD.bazel src specs proofs cli document grammar projection rules strict "$work"
  # The packages of the copy use each other, and coilson as it is.
  sed -i -e "s#\"//#\"//$work/#" -e "s#$work/:#$work:#" -e "s#//$work/\(third_party\|visibility\)#//\1#" "$work"/BUILD.bazel "$work"/*/BUILD.bazel
}
builds() { $build "${MODULE:-}//$work/cli:sigma_hits" > "$log" 2>&1; }
passes() { SIGMA_HITS=$program python3 -B tests/program.py > "$log" 2>&1; }

copy
{ builds && passes; } || { cat "$log" >&2; echo "fails without a patch" >&2; exit 1; }

[ $# -gt 0 ] || set -- tests/refused/{proofs,tests}/*.patch
failed=0
for patch in "$@"; do
  copy
  git apply --directory="$work" "$patch"
  if [ "$(basename "$(dirname "$patch")")" = proofs ]; then
    if builds; then echo "accepted: $patch" >&2; failed=1; continue; fi
    grep -q "doesn't prove" "$log" || { cat "$log" >&2; echo "$patch: refused, but not by a proof" >&2; failed=1; continue; }
    why=$(grep -m1 "doesn't prove" "$log")
  else
    builds || { cat "$log" >&2; echo "$patch doesn't build" >&2; failed=1; continue; }
    if passes; then echo "not found by any test: $patch" >&2; failed=1; continue; fi
    # Credit an explicit mismatch in the relevant checks, never an exception or a missing program.
    case "$(basename "$patch" .patch)" in
      a-channel-*|all-hits-*|held-hits-*) section=cost ;;
      a-cut-*|a-missing-*|evtx-damage-*|unreadable-lines-*) section=seam ;;
      a-hidden-*|a-hit-*|a-log-*|a-partial-*|no-parent-*) section=windows ;;
      alias-loses-number) section='windows|trace_values' ;;
      a-number-*) section='reading|meaning|expressions' ;;
      an-address-*|quotes-*|refusals-*) section=reading ;;
      an-idle-*) section='reading|seam' ;;
      escapes-*) section=report ;;
      kernel-*) section=kernel_file ;;
      links-*) section=files ;;
      quoted-boolean-*) section=meaning ;;
      regex-*) section='reading|meaning|expressions|random_expressions' ;;
      rule-location-*) section=authors ;;
      *) section='[a-z_]+' ;;
    esac
    if ! why=$(grep -m1 -E "^CHECK ($section): " "$log"); then
      cat "$log" >&2
      echo "$patch: failed outside the expected checks ($section)" >&2
      failed=1
      continue
    fi
  fi
  echo "found: $(basename "$patch" .patch): ${why:0:110}"
done
exit $failed
