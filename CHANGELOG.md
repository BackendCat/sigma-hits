# Changelog

## 0.1.0 - 2026-12-26

The first version. [docs/guarantees.md](docs/guarantees.md) lists what it promises, and what holds each promise.

- `sigma-hits --windows` runs each Sigma rule on the Windows events that it is for, `--log` the rules for another log, and `--any-log` all rules on all records.
- `--windows` requires the [count and status](docs/json.md#windows-input) from each `evtx --flat` run. Incomplete input or an evtx error gives status 2 or 3.
- `--windows` accepts the 1024 fields that evtx can write. Other modes keep the 256-field limit.
- The report names the rules that hit, with the most serious first, and those that were refused, had no records, or could not hit.
- `--json` gives each hit with its record, and what became of each rule.
