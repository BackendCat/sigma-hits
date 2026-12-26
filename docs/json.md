# The JSON output, and records from elsewhere

With `--json`, each line on standard output is a hit, and each line on standard error says what became of a rule or a record. Until version 1.0 a new version
may add fields, and the changelog says so if one goes.

## Windows input

`--windows` reads [evtx --flat](https://github.com/BackendCat/evtx/blob/main/docs/json.md#end-of-a-flat-stream).
Each invocation ends with one line like this, including the final newline (LF).

```json
{"__end":"evtx","records":63,"status":0}
```

The three fields are required. `records` and `status` are unsigned JSON integers.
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

For a refused rule, `line` counts from the beginning of the file, even
in the second document. Use `source`, `line`, `column` and `reason` together.
An unmapped [trace category](meaning.md#file-access-and-rename) is refused.
A mapped category with no events for it has fate `no_record`.

A field in `missing` with fate `ran` can mean that a filter of the rule does nothing.

## Everything else

- `{"kind":"record_error","line":9,"reason":"..."}`: a record that couldn't be read. No rule saw it.
- `{"kind":"no_rule","channel":"Setup","records":3}`: three events on Setup met no channel, category or trace restriction of a loaded rule. Rules for all Windows events can still see them.
- `{"kind":"evtx_error","reason":"..."}` reports an incomplete Windows stream. For each distinct nonzero evtx `status`, a separate entry includes that code and the first `line` that reported it.
- `{"kind":"summary", ...}` is the last line. A missing summary or `complete: false` means the run was incomplete. It has the sum of each fate, `lines`, `record_errors`,
  `partial` (events marked incomplete, also hidden events with evtx 0.1.0), `hidden` (events that evtx 0.2.0 found inside another event, with `__hidden` in `record`), `hits`, `left_out_files` (files in the folders that are hidden or not named `.yml` or `.yaml`) and `status`.

`lines` and hit locations count physical lines. With `--windows`, `end_lines` counts lines recognized by the reserved name, including invalid ends.
Subtract `end_lines` and `record_errors` from `lines` for the number of events read.
Check `status` too. A complete stream can still contain records that sigma-hits refused.

## Records from elsewhere

A record is one line with one JSON object. Allow at most 256 fields and 4 MiB including LF if present. Each name must be unique. Values are text, booleans, null or integers of at most 128 characters including a minus sign. This turns
objects within objects into fields such as `userIdentity.type`, as rules for cloud logs name them, and fractions into text:

<!-- flatten -->
```bash
jq -c '. as $all | [paths(type != "object" and type != "array") as $path |
  {($path | map(tostring) | join(".")): ($all | getpath($path) | if type == "number" then tostring else . end)}] | add // {}'
```

Elements of a list get names such as `answers.0`.
