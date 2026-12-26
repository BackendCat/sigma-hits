# The JSON output, and records from elsewhere

With `--json`, each line on standard output is a hit, and each line on standard error says what became of a rule or a record. Until version 1.0 a new version
may add fields, and the changelog says so if one goes.

## Hits

`{"kind":"hit", ...}` in the order of the records:

| Field | |
|---|---|
| `rule` | The number of the rule, from 1, in the order in which rules were read |
| `source` | Its file, with `#2` and so on if the file holds several |
| `id`, `title`, `author`, `level`, `logsource` | From the rule. `id` is `source` if it has none. `level` is `critical`, `high`, `medium`, `low`, `info` or `no level`. `logsource` is as in `windows/process_creation` |
| `line` | The line of the record in the input |
| `record` | The record, byte for byte as it came |

## Rules

`{"kind":"rule", ...}` has the first fields of a hit, and `fate`:

| `fate` | | More fields |
|---|---|---|
| `ran` | It saw every record of its log | `records`: how many these were. `hits`. `missing`: fields of the rule that none of them had, or only empty |
| `could_not_hit` | No record had the fields that it needs | The same |
| `no_record` | There was no record of its log | The same |
| `other_log` | It isn't for this kind of log | |
| `refused` | It has something that this program doesn't do, or it is broken | `line`, `column`, `reason` |

A field in `missing` with fate `ran` can mean that a filter of the rule does nothing.

## Everything else

- `{"kind":"record_error","line":9,"reason":"..."}`: a record that couldn't be read. No rule saw it.
- `{"kind":"no_rule","channel":"Setup","records":3}`: events of a log that no rule is for.
- `{"kind":"summary", ...}` is the last line. If it isn't there, or `complete` is false, the run broke off. It has the sum of each fate, `lines`, `record_errors`,
  `partial` (events that `evtx` marked, since it couldn't give them whole), `hits`, `left_out_files` (files in the folders that are hidden or not named `.yml` or `.yaml`) and `status`.

A program in front that breaks off looks like the end of the records. In a script, write `set -o pipefail`, or look at `${PIPESTATUS[@]}`.

## Records from elsewhere

A record is one line with one JSON object: at most 256 fields and 4 MiB, no field twice, no objects, arrays or numbers with a fraction or exponent. This turns
objects within objects into fields such as `userIdentity.type`, as rules for cloud logs name them, and fractions into text:

<!-- flatten -->
```bash
jq -c '. as $all | [paths(type != "object" and type != "array") as $path |
  {($path | map(tostring) | join(".")): ($all | getpath($path) | if type == "number" then tostring else . end)}] | add // {}'
```

Elements of a list get names such as `answers.0`.
