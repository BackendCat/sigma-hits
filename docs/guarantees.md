# What sigma-hits promises

A proof shows that the code does what is written down. This page is what we wrote down, so that you can see what is missing. Most promises say
what can't happen, and a program that refuses every rule would keep them. So look also at the rows that say what is taken.

"Proof" means that a build with proofs checks this very sentence for the code in the program. The clauses stand in the file that is named, above the
function. Names of tests are functions in [tests/program.py](../tests/program.py), if no file is named.

## Finding hits

| Promise | Held by | Where |
|---|---|---|
| For the tests of single fields in a rule, and any record: the rule hits exactly if `and`, `or` and `not` over the answers of these tests say so. Missing fields and `not` around brackets are included. | proof, and tests for how the file becomes this form | [src/lib.rt](../src/lib.rt): `compile`, `run`; [specs/Lib.antt](../specs/Lib.antt): `correct`; `meaning` |
| `contains`, `startswith`, `endswith` and whole texts find what they say. | proof | `contains`, `matches_text` |
| `*` and `?` match as they should. | tests: each pattern of up to 4 characters on each text of up to 4, against Python. The proof says only that the code fills [the table](../specs/Lib.antt) that we wrote down | `meaning`; `wildcard` |
| For every character sequence, the search of a compiled expression terminates and reports a hit exactly when some prefix ends in its goal language. | proof | [find](../src/search.rt), [prefix languages](../specs/Search.antt), [exact](../specs/Ends.antt) |
| Reading the syntax, expanding repeats and choosing a minimum length and required literal preserve the intended searches. | tests, including both Rust regex and RE2 on 222 corpus values and 300,000 random pairs in the shared subset | `expressions`, `random_expressions`, [compiler](../rules/src/regex/lower.rt) |
| With many rules at once, each gets its own answer. | proof | `check`: `hits`; `every_hit` |
| Modifiers, numbers, `null` and words without a field work as [this page](meaning.md) says. | tests | `meaning`, `reading` |
| With `--windows`, a rule sees the events of its log and no others. | tests | `windows`; [tests/taxonomy.py](../tests/taxonomy.py) |
| SigmaHQ's rules hit their own test logs as often as SigmaHQ says. | tests on all 444 scored logs at `7e5653f` | [tests/sigmahq.py](../tests/sigmahq.py) |

### What the regex proof starts with

A compiled expression names sets of prefixes. A name can ask whether
the last character follows a prefix in another set, test a gap, or take
the union or intersection of two earlier sets. The empty prefix has no
last character. This gives each name a meaning even for `(a?)*`.
The proof of `find` has no premise about the text. It includes the gap
after the last character, even on empty text.

[The bound](../specs/Ends.antt) counts a goal lookup, every gate and
every class range per gap up to the first hit. This model costs at most
`(characters + 1) * (1 + gates + ranges)`. The code keeps two rows and
can stop a class scan early. The checker does not count machine
instructions. It also does not verify the translation from rule text
to these names. For example, a compiler that requires `a` for `a?b`
could lose the hit on `b` and still pass the search proof.

The literal check considers only adjacent singleton classes in a
required sequence. Every match includes those characters together.
A positive repeat includes at least one copy. The compiler skips optional
parts and choices with several arms. For length it adds lower bounds in
a sequence and takes the smaller one at a choice. Scanning for the
literal also takes at most linear work in text length times expression size.

## Knowing what was not looked for

| Promise | Held by | Where |
|---|---|---|
| A rule that is listed as COULD NOT HIT can't hit any record whose fields are missing or empty where they were so in all records of its log. | proof, and tests that the program notes these fields rightly | `could`: `sound`; `could_is_sound`; `could` |
| Each rule of each file that was named gets exactly one fate, and one that is refused has its file, line and reason. | tests | `files`, `refused`, `reading`, `authors` (terminal and JSON) |
| Unsupported detections are refused when checked. Unknown levels become `no level`. | proof for keys that stand twice, else tests | [grammar/src/lib.rt](../grammar/src/lib.rt): `seen`; `refused`; [tests/damage.py](../tests/damage.py) |
| A YAML file is read as PyYAML reads it, or refused. | tests: 3,807 public files, and 22,842 with damage. A tab behind the indentation is read here and refused there | [tests/trees.py](../tests/trees.py), [tests/damage.py](../tests/damage.py) |
| The status is 0 only if some rule had a record to look at. | tests | `streams`, `case` |
| The report counts skipped entries (each hidden folder once) and groups events outside log-specific rules by channel. | tests | `files`, `report` |
| The report says how many events `evtx` marked as broken or hidden, and how many hits of each rule are such events. | tests | `windows` |

## Records

| Promise | Held by | Where |
|---|---|---|
| Given a list of IDs, the Kernel-File test succeeds exactly when `Provider_Name` is the exact provider string and the string or number in `EventID` spells a listed ID. | proof on the given JSON object and list | [projection/src/lib.rt](../projection/src/lib.rt) `kernel_file`, [specification](../projection/specs/Lib.antt) |
| The CLI uses disjoint access and rename lists, selects on the original fields and keeps any service constraint. | tests | `kernel_file` and `trace_values` in [tests/program.py](../tests/program.py), [15 public rules](../tests/trace.py) on made-up events |
| A record in which a name stands twice is refused. | proof | [strict/src/lib.rt](../strict/src/lib.rt): `strict` |
| The JSON reader returns a value exactly when the specified parser at depth 128 returns that value with UTF-8 strings and unique names. The CLI also checks the [record limits](#resource-limits) and flat shape. | proof for the reader, tests of the CLI against Python with 40,000 damaged lines | [`Strict`](../strict/specs/Lib.antt), `strict`; [tests/damage.py](../tests/damage.py) |
| Each record increments the current count or marks overflow. Each end checks the count and resets it. A later good count cannot undo a failed check. | proof for the counter, given the calls for records and ends | [projection/src/lib.rt](../projection/src/lib.rt) `Parts` |
| With `--windows`, a missing end, a count mismatch or an evtx error makes the report incomplete and sets status 2 or 3. No rule sees an end. | tests, including every byte cut of two joined runs | `seam`, [tests/sigmahq.py](../tests/sigmahq.py) |
| The field limit is 1024 for Windows and 256 for other modes. | proof of the structural check against the given limit, tests of the limits chosen | [projection/src/lib.rt](../projection/src/lib.rt) `flat_with_limit`, `widths` |
| A broken or very long line costs only itself. It is named, and the status is 2 or 3. | tests | `streams` |
| `--json` gives the record byte for byte. | tests | `streams` |

## Hostile files

| Promise | Held by | Where |
|---|---|---|
| Nothing in a record, a rule or the name of a file can control the terminal through the report. | tests. **Not for `--json`**, which gives the record as it is; JSON has control characters only as escapes, apart from C1 | `report` |
| No link in a folder of rules is followed. | tests | `files` |
| Nothing is written, changed or sent, apart from standard output and standard error. | nothing: read in the code | |

## Together

| Promise | Held by | Where |
|---|---|---|
| A broken rule doesn't keep others from running, also in the same file. | tests | `files` |
| The hits are the same whether a rule runs alone or with all others. | proof for the matching, tests for the program | `every_hit`; [tests/sigmahq.py](../tests/sigmahq.py) |
| If the output is closed or its disk is full, the status isn't 0. | tests | `streams` |

## Resource limits

The tests in `program.py` check selected limits at the command line. The
following work estimates come from reading the implementation.

- One rule file and one input line each fit in 4 MiB. The line limit
  includes LF if present. A flat event can fit evtx's 8 MiB limit and
  exceed this one. A skipped line adds 2 to the status. Check `record_errors` as well as `complete`. With
  `--windows`, an upstream omission reported by evtx also adds 2 to the
  status, even when the count agrees.
- A Windows record can have 1024 fields, other records 256. The
  duplicate check compares each name with later names, at most 523776
  pairs for Windows and 32640 otherwise. Integers have at most 128
  characters. Arrays and nested objects are refused.
- Rule folders allow 128 levels. YAML allows depth 32 and 4096 keys per
  map. Conditions and regex groups allow depth 64. Base64 and
  base64offset take at most 65536 bytes of literal input.
- A rule has 4194304 expansion units. A charged scalar costs its UTF-8
  length plus eight. Each use of a regular expression also costs 32
  units per compiled cell. The limits are 4096 source bytes, 1000 per
  repeat count and 8192 expanded cells. See [rule reading](reading.md#rules).
- A general wildcard uses two rows of pattern length plus one. Work
  grows with pattern length times field length, summed across tests
  and rules. A substring search can also compare the needle at many
  positions. There is no overall rule count or matching time limit.
- For C distinct channels without a rule, lookup takes logarithmically
  many name comparisons in C. The index and report keep channel names
  and counts in memory. The number of distinct names has no fixed cap.
- JSON output repeats the entire record per hit. After appending a
  complete hit that takes the buffer over 1 MiB the program writes
  the batch. Pending bytes can therefore reach 1 MiB plus one hit.
  This does not cap total output, rule storage or the final report.
  See `cost` in [the program tests](../tests/program.py).

## What we rely on

- **Rattle's compiler and AnTT.** An error there could make a proof worth nothing. The tests don't use them for their expectations.
- **The program in front.** `--windows` relies on `evtx --flat` to reserve `__end`, count the events it wrote and report damage.
  [The end check](json.md#windows-input) cannot detect a whole missing run, edited output with the right count, or events the reader silently missed.
  Other modes have no end check.
- **The trace schema.** Only the caller can tell which IDs mean which operation and whether the fields have the right names.
- **The table of logs**, which is Sigma's own. If a new version of Windows or Sysmon changes a number, rules go to the wrong events.
- **coilson**, the reader of JSON, whose copy is in [third_party/coilson](../third_party/coilson) with its proofs.

## What we do not promise

- **That no hits means no attack.** Rules look for what somebody has seen before, and who has the machine can clear its logs. Look at which rules ran, and use a
  second program.
- **That a hit is an attack.** Read the rule: many list what else causes it.
- **That every rule that can't hit is listed.** The program looks at which fields are there, not at which values are possible.
- **That a rule means what its author wanted.** A field with a wrong name shows only in the list of missing fields.
- **A wall clock limit.** Large expressions on long values cost more. With SigmaHQ's rules for Windows a script block of 4 MB took 4 seconds, and 9 seconds
  when it held the words that the expressions look for first. Somebody who fills a log with such events makes you wait.
- **Correct times.** They stand in the report as the record has them.
