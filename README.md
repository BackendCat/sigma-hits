# sigma-check

Run rules for a single preselected log source against flat UTF-8 JSON
lines. Match key names exactly. Use a JSON integer for EventID. An
EventID of "7" will miss the numeric value 7. This program checks the
shape of logsource and does no routing or renaming.

    ./sigma-check RULES... <records.jsonl >hits.jsonl 2>account.jsonl

Pass files or directories. Every regular file in each directory counts,
regardless of extension. Use a directory of rules. Repeated inputs count
again. Documents separated by a line starting with --- get distinct
numbers. An unreadable path, symbolic link, oversized file or empty
directory gives one refusal.

Each hit carries the source, occurrence, id, title, author, line number
and event. A missing id defaults to path#document. Keep both streams.
Standard error carries record errors, named refusals, field warnings and
a closing summary. Check the exit status and require a complete summary.
A lost output stream can prevent a complete account.

A fields_absent warning names each accepted rule whose referenced field
names were all absent from valid records. A null value counts as present.
Keyword searches without named fields do not get this warning. A rule
with negation may still have hits. Check the source, field spelling and
types before drawing conclusions from a quiet run.

| Status | Meaning |
|---|---|
| 0 | All rules accepted and every line processed |
| 1 | At least one refusal |
| 2 | Record error, incomplete run or bad invocation |
| 3 | Both a refusal and a record or run error |

An example with a deliberate unknown modifier gives one hit, a refusal
for document 2 and status 1.

    echo '{"EventID":7,"Provider_Name":"Test-Provider"}' | ./sigma-check tests/evtx.yml

For the EVTX flat projection, keep the producer account too. In Bash,
read both statuses immediately. A projection error can drop a record
before it reaches the checker.

    evtx --sigma --account-json sample.evtx 2>source.jsonl |
        ./sigma-check rules/ >hits.jsonl 2>account.jsonl
    statuses=("${PIPESTATUS[@]}")
    printf 'evtx %s, sigma-check %s\n' "${statuses[@]}"

## Supported input

See [What a hit means](docs/meaning.md) for the field and condition rules
and [Design](docs/design.md) for the Sigma version and tool comparisons.

* A rule needs title, logsource, named selections and a complete condition.
  Search names use ASCII letters, digits and underscores. Start with a
  letter or underscore. Use and, or, not, parentheses, 1 of and all of.
* Use maps, lists of maps, keyword lists or field value lists. Supported
  modifiers include contains, startswith, endswith, cased, windash,
  exists, all, cidr, fieldref and specific Base64 chains. See the
  [exact operand rules](docs/meaning.md).
* Regex including flags, expand, filters and correlations give named
  refusals. Validate unused selections too.
* See the [text profile](docs/profile.md) for YAML, integer spelling
  and JSON limits. Quote ambiguous values such as no, 012 and 1e3.
  A record error names the line. Processing continues at the next LF.
* The file and line limits are 4 MiB each. YAML depth is bounded at 32,
  condition nesting at 64 and JSON fields at 256. Each selection pass
  has a budget of 4194304 units, charging eight plus the UTF-8 byte
  count for each operand visited. Rules stay in memory. Wildcard work
  grows with the product of pattern and field lengths.

## Build and checks

Build //cli:sigma_check with the proved x86_64 Linux Rattle toolchain.
Use a workspace with rattle and matrix_client for the coilson dependency.
The module override expects Rattle sources at .cache/upstream. The
sigma-check link points at .cache/sigma_check. Copy the build product
there or install the static executable directly as sigma-check. No
Python interpreter, worker, table file or runtime service is required.

For comparison build //worker:judge into .cache/judge and //tests/tree:tree
into .cache/tree. The separate sigma-oracle command uses the Python
adapter, PyYAML 6 and judge. Use Python with Unicode 16.0.0 to reproduce
the case table. Run //:sigma_test and these checks with writable TMPDIR.

    PYTHONPATH=. python3 tests/test_sigma.py -v
    python3 tests/reader_cases.py "$TMPDIR"
    python3 tests/scalars.py "$TMPDIR" .cache/tree
    python3 tests/benchmark.py "$TMPDIR"
    python3 tests/benchmark.py "$TMPDIR" "$PWD/sigma-oracle"
    python3 tests/trees.py .cache/tree RULES
    PYTHONPATH=. python3 tests/differential.py RULES

The differential command expects a mixed collection with refusals.
It streams 100000 generated events. Set SAMPLE to a valid JSONL file
to compare that input instead. Keep public rule sets outside this tree.

## Scope of the checks

The total contracts cover the YAML document reader on normalized
Unicode, strict JSON, the flat guard, ordered field projection and
the typed matcher. They are separate statements. File and stream
handling, assembly of document events, operand and condition resolution,
field view allocation, Unicode case mapping, address and encoding
transforms and reporting have executable tests. There is no single
proof from operating system input through output.
