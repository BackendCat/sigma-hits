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
Standard error carries record errors, named refusals and a closing summary.
Check the exit status and require a summary. Output is batched until the
next batch or EOF. A lost output stream can prevent a complete account.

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
  modifiers are contains, startswith, endswith, cased, windash, exists
  and all. Regex, networks, encodings, expansion and other unsupported
  modifiers refuse the rule, even on a branch the condition does not use.
* Quote strings that look numeric or ambiguous in YAML. In detection
  values use decimal integers up to 128 characters, true, false, null or
  text. No implicit empty values, block scalar field values, aliases,
  anchors, directives, merge keys, explicit tags or duplicate keys.
* Records must be objects with unique names and scalar values. Use strings,
  decimal integers, booleans or null. A bad line gives a record error.
* File and line limit 4 MiB each, YAML depth 32, expanded rule depth 128.
  Each encoded rule, admission request or record must fit in 16 MiB.
  The rule set stays in memory. Wildcard work grows with the product of
  pattern and field lengths.

## Build and checks

Use a proved x86_64 Linux Rattle build of //worker:judge. Place its
executable in .cache/judge. The local module override expects the Rattle
source tree at .cache/upstream. The binary is a build product. The Python
adapter requires Python 3.10 or later and PyYAML 6. There is no fallback
matcher. Run the Rattle test target //:sigma_test and then, with TMPDIR
set to a writable scratch directory, run

    PYTHONPATH=. python3 tests/test_sigma.py -v
    python3 tests/faults.py "$TMPDIR"
    python3 tests/benchmark.py "$TMPDIR"

The proof starts with typed trees, projected records and admission flags.
It covers compilation, evaluation, ordered hit indices and the partition
of rule positions. Directory traversal, YAML and JSON decoding, name and
pattern resolution, Unicode folding, framing and output are tested code
outside that proof.
