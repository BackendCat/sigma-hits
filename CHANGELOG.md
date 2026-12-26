# Changelog

## Unreleased

- With `--windows`, an event marked as damaged now gives status 2 (3 if rules were also refused), even when the final count is correct. Hits are kept.

## 0.3.0

- Add optional unproved builds for macOS, ARM64 Linux and older x86-64 Linux PCs. See [installation](docs/portable.md).

- Use [`--kernel-file ID=CATEGORY`](docs/meaning.md#file-access-and-rename) with `--windows` for file access and rename events. The provider alone leaves the operation unknown.
- Load 2,425 of 2,426 rules in SigmaHQ's `rules/windows` at `7e5653f` with both operations mapped. Without mappings, 2,417 load.
- Show each refused rule's file, line, column and reason in the terminal. Point to the service or category in both reports. Suggest fixes for common rule mistakes.
- Match quoted `true` and `false` against JSON booleans just as their upper-case spellings do.
- Keep numbers, booleans and null when adding Windows field names such as `FileSize` for `File Size`.
- Avoid copying field names that already have the spelling the rules use.
- Look up channels without rules in a sorted index. JSON keeps the order
  of first appearance. The terminal lists the most frequent first.
- Write complete JSON hits as soon as the pending batch exceeds 1 MiB.
  One record can still produce many hits. See [limits](docs/guarantees.md#resource-limits).
- Reuse two rows when matching wildcards against long fields.

## 0.2.0

- Search fields and keywords with [regular expressions](docs/meaning.md#regular-expressions), including lists, `all` and negation.
- Wildcards and text modifiers such as `startswith` now also match numbers in a record. In 0.1.0 `EventID: '46*'` never hit.
- Mark and count hits on events that evtx 0.2.0 found hidden in the log. The summary of `--json` has a new number, `hidden`.
- Read an omitted value in a YAML block map as `null`. Quoted empty text stays distinct.
- Run 2,861 of SigmaHQ's 2,879 Windows rules at `7e5653f`. All 444 scored logs give the expected counts.

## 0.1.0 - 2026-12-26

The first version. [docs/guarantees.md](docs/guarantees.md) lists what it promises, and what holds each promise.

- `sigma-hits --windows` runs each Sigma rule on the Windows events that it is for, `--log` the rules for another log, and `--any-log` all rules on all records.
- `--windows` requires the [count and status](docs/json.md#windows-input) from each `evtx --flat` run. Incomplete input or an evtx error gives status 2 or 3.
- `--windows` accepts the 1024 fields that evtx can write. Other modes keep the 256-field limit.
- The report names the rules that hit, with the most serious first, and those that were refused, had no records, or could not hit.
- `--json` gives each hit with its record, and what became of each rule.
