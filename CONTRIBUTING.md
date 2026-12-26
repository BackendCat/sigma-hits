# Contributing

## Before a change

- **A hit that is missed without a word is the worst fault.** If something can't be done rightly, the rule is refused by name. A rule that is refused can be
  looked for elsewhere.
- Open an issue first for a change of a promise: a clause above a function, a definition in a `specs/` folder, the meaning of a status, or a field of `--json`.
- Never put a public rule or a real log into this repository. Rules have their own licence, and logs have people in them. Tests make their own.

## Setting up

You need x86-64 Linux with AVX2, [Bazelisk](https://bazel.build/install/bazelisk) as `bazel`, and Python 3.10 or later.
[Rattle](https://github.com/anthropics/rattle) has to be in `.cache/upstream`, at commit
`3237c1496bb7566637d2bacf51c67d8c984d4e56` and with its compiler in `rattle/build/rattle`.
[rattle-prebuilt](https://github.com/BackendCat/rattle-prebuilt#on-your-computer) says how to unpack one that is already built.

## Where things are

| Folder | |
|---|---|
| `src`, `specs`, `proofs` | Matching a rule with a record, with the main proofs |
| `grammar`, `document` | YAML |
| `rules` | From YAML to a rule |
| `strict`, `projection` | From a line of JSON to the fields that rules ask for |
| `cli` | The program: files, logs of Windows, report |
| `third_party/coilson` | The reader of JSON, by others |

## Checks

```sh
bazel build //...                           # with all proofs
bazel test //...
python3 -B tests/program.py                 # the program: rules, records, files, report
tests/refused/run.sh                        # plants bugs, which the proofs or the tests have to find
```

These need files by others, and PyYAML for the last three. The first three have a line at their head that says where to get the files:

```sh
python3 -B tests/taxonomy.py sigma-appendix-taxonomy.md    # the table of logs
python3 -B tests/sigmahq.py SIGMA EVTX                     # SigmaHQ's rules on their own logs
python3 -B tests/trace.py SIGMA                            # coverage and generated trace events at 7e5653f
python3 -B tests/readme.py SIGMA EVTX                      # what the README shows; needs jq
python3 -B tests/trees.py bazel-bin/tests/tree/tree SIGMA/rules
python3 -B tests/scalars.py /tmp bazel-bin/tests/tree/tree
python3 -B tests/damage.py bazel-bin/tests/tree/tree bazel-bin/cli/sigma_hits SIGMA/rules
```

`tests/compare.py` lists where Hayabusa, Chainsaw, Zircolite and evtx-sigma-checker answer otherwise. If something new shows up there, it belongs into
[docs/meaning.md](docs/meaning.md).

## A release

The version is in `MODULE.bazel`, `cli/src/main.rt` and the README. A tag `v*` starts `.github/workflows/release.yml`, which makes the
archive and a draft. `tools/release.sh VERSION` makes the same archive and publishes nothing.

## Rules

- A new function in a proved folder gets its `ensures`. No `partial`, no `unproved`, no `axiom`, no hole.
- A new planted bug is a patch in `tests/refused/proofs/` or `tests/refused/tests/`.
- A new promise gets a row in [docs/guarantees.md](docs/guarantees.md). A row gets weaker only with a line in the changelog.
- The report is for somebody who is tired and doesn't know Sigma well.
- Comments say why, not what. Text is plain ASCII, except for AnTT's own symbols.
