# The JSON output, and records from elsewhere

`--json` writes hits to stdout and diagnostics to stderr. Argument errors may give plain text without a summary.
Before 1.0 fields may change. See the changelog.

## Windows input

`--windows` reads [evtx --flat](https://github.com/BackendCat/evtx/blob/main/docs/json.md#end-of-a-flat-stream).
Each invocation ends with one line like this, including the final newline (LF).

```json
{"__end":"evtx","records":63,"status":0}
```

Use exactly these fields. `records` and `status` are unsigned 64-bit and 8-bit JSON integers respectively.
The count includes every event line, even one that sigma-hits could not read.
The end line never goes to a rule. The name `__end` is reserved by evtx.
Windows events may have up to 1024 fields. The 4 MiB line limit includes the final LF. Integers allow up to 128 characters including a minus sign.
A larger event counts toward the end check and is reported as unreadable.
The Windows report omits "No rule hit" if the stream was incomplete or any event was unreadable or marked as damaged.

You can join runs with `cat` or a loop. Each count starts at zero after the previous end.
An event after an end starts another run and needs its own end. A missing or invalid end,
a wrong count or any evtx error makes the whole report incomplete, even if the last run succeeded.
A cut exactly between runs leaves a valid stream. Check how many runs you expected.

evtx status 1 means damage and 2 means failure. Either sets the input error bit in sigma-hits,
as does an incomplete stream or an event marked as damaged. The exit status is 2, or 3 if rules were also refused.
Hits already written still describe the records received.

`--log` and `--any-log` take ordinary records. Neither checks for an end line.
Use `set -o pipefail` in Bash to catch errors in other stages of a pipeline.

## Hits

`{"kind":"hit", ...}` in the order of the records:

| Field | |
|---|---|
| `rule` | The number of the rule, from 1, in the order in which rules were read |
| `source` | Its file, with `#2` and so on if the file holds several |
| `id`, `title`, `author`, `level`, `logsource` | From the rule. Missing IDs default to `source`. Parse errors may leave them empty. Use `critical`, `high`, `medium`, `low` or `info`. Anything else gives `no level`. `logsource` is as in `windows/process_creation` |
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
| `refused` | Find the failure by source and position | `line`, `column`, `reason` |

For a refused rule, `line` counts from the beginning of the file, even
in the second document. Use `source`, `line`, `column` and `reason` together.
An unmapped [trace category](meaning.md#file-access-and-rename) is refused.
A mapped category with no events for it has fate `no_record`.

A field in `missing` with fate `ran` can mean that a filter of the rule does nothing.

## Everything else

- `{"kind":"record_error","line":9,"reason":"..."}`: a record that couldn't be read. No rule saw it.
- `{"kind":"no_rule","channel":"Setup","records":3}`: three events on Setup met no channel, category or trace restriction of a loaded rule. Rules for all Windows events can still see them.
- `{"kind":"evtx_error","reason":"..."}` covers invalid ends and incomplete streams. Each distinct nonzero evtx `status` gets its own entry with the first affected `line`.
- `{"kind":"summary", ...}` is the last line. A missing summary or `complete: false` means the run was incomplete. It has the sum of each fate, `lines`, `record_errors`,
  `partial` (events marked incomplete, also hidden events with evtx 0.1.0), `hidden` (events that evtx 0.2.0 found inside another event, with `__hidden` in `record`), `hits`, `left_out_files` (skipped entries, each hidden folder counts once) and `status`.

`lines` and hit locations count physical lines. With `--windows`, `end_lines` counts lines recognized by the reserved name, including invalid ends.
Subtract `end_lines` and `record_errors` from `lines` for the number of events read.
If a read or write stops the stream, `summary.io_error` gives the reason. The hit count includes matches whose output failed.
Check `status` too. A complete stream can still contain records that sigma-hits refused.

## Records from elsewhere

Send one JSON object per line, up to 256 unique fields and 4 MiB including LF.
Use text, booleans, null or integers up to 128 characters including any minus sign.
This filter flattens nested fields, stringifies numbers and drops empty arrays and objects.

<!-- flatten -->
```bash
jq -c '. as $all | [paths(type != "object" and type != "array") as $path |
  {($path | map(tostring) | join(".")): ($all | getpath($path) | if type == "number" then tostring else . end)}] |
  if group_by(keys[0]) | any(length>1) then ("duplicate path\n" | halt_error(2)) else add // {} end'
```

Elements of a list get names such as `answers.0`.
