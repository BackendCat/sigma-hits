# What a hit means

A rule is read by [version 2.1.0 of the Sigma specification](https://github.com/SigmaHQ/sigma-specification/tree/v2.1.0/specification).
Where that leaves something open, this page says what sigma-hits does.

## Which records a rule sees

With `--windows`, use complete [evtx --flat runs](json.md#windows-input). The report covers the records received across all runs.
The last line of each run gives the count and status. It never goes to a rule.

The `logsource` of a rule decides. The tables of the
[Sigma taxonomy](https://github.com/SigmaHQ/sigma-specification/blob/v2.1.0/specification/sigma-appendix-taxonomy.md) say which channel a
`service` means, and which event numbers of which channel a `category`. They are in [cli/src/windows.rt](../cli/src/windows.rt).

- Channels are compared without regard to case and spaces. Seven have a second name there, since real logs call them otherwise.
- `registry_add` and `registry_delete` share event 12 of Sysmon. `EventType` tells them apart.
- `process_creation` also means event 4688 of the Security log, with these names:

  | In 4688 | In the rule |
  |---|---|
  | `NewProcessName` | `Image` |
  | `ParentProcessName` | `ParentImage` |
  | `MandatoryLabel` | `IntegrityLevel` |
  | `SubjectLogonId` | `LogonId` |

  4688 has no `OriginalFileName`, `Hashes`, `ParentCommandLine` or `CurrentDirectory`. It has `CommandLine` only if a policy turned that on.
- Other events of the Security log that Sysmon also has, such as 4657 for the registry and 5156 for connections, aren't used for categories.
- A rule for Windows without `service` and `category` sees all events. A rule without `product` runs if its `service` or `category` is one of Windows.
- `file_access` and `file_rename` come from tracing, and no event log has them. Such rules are refused.

With `--log`, a rule runs if everything in its `logsource` is so in what you gave. With `--any-log`, all run on everything.

## Names of fields

Names are compared exactly, with case. For Windows events, these names are added, if the event doesn't have them already:

- `NewValue` for `New Value`, as Defender's log has it;
- `Operation` for `UserData.Operation_ClientFailure.Operation`, and so on;
- `Data` for `Data[0]`, `Data[1]` and so on together, one on each line.

If a field stands twice in an event, `evtx` names the second `Name#2`, and a rule for `Name` sees the first. `evtx` marks an event with `__partial` if it
couldn't give it whole, or if it was hidden behind another: somebody removed it, or put it there. Rules run on these events too and don't see the mark.
The report counts them, and says at each rule how many of its hits have it. With `--json` it stands in `record`.

If a log was cleared (events 104 and 1102), `Channel` in a rule is the log that was cleared.

## Values

- Text is compared whole, and capital and small letters are the same unless the rule says `cased`.
- `*` is any text, also none, and `?` is one character. `\*`, `\?` and `\\` are these characters themselves. Any other `\` is just that.
- A number, `true` or `false` in a rule matches the same in the record, and also text that is spelled so. `7` doesn't match `07`.
- `null` matches a field that is missing or null. `''` matches a field that is there and empty.
- A missing field fails every test, so `not` of that test is true.
- `exists: true` is true for a field that is empty or null.

A list of values means any of them, or all with `|all`. A map means all of its lines. A list of maps means any. Words without a field name are
looked for inside each text of the record, but not in names of fields, nor in `__file`, `__offset`, `__id` and `__written`, which `evtx` adds.

| Modifier | |
|---|---|
| `contains`, `startswith`, `endswith`, `all`, `cased`, `exists` | As in the specification |
| `windash` | `-`, `/` and three longer dashes are the same everywhere in the text |
| `cidr` | An address in this block, IPv4 or IPv6. A field that is no address fails |
| `fieldref`, `fieldref\|contains` | Compares two fields of the record |
| `base64\|contains`, `base64offset\|contains`, with `wide` or `utf16le` before them | Looks for the encoded text |

All others are refused, as are these in other combinations.

In a condition, `not` binds before `and`, and `and` before `or`. `1 of them` and patterns such as `all of filter_*` leave out selections that begin with `_`.
A pattern without any selection is an error. A list of conditions means any of them.

One rule gives at most one hit on one record.

## COULD NOT HIT

For each field of a rule, the program notes whether any record of the log had it, and whether it was ever more than an empty text. A rule is listed if it can't be
true on any such record, whatever stands in the other fields. That is [proved](guarantees.md). The other way round it is no promise: a rule that isn't listed
may still be unable to hit, for example since a program version has other values.

## Where other programs answer otherwise

Compared on 85,063 events of [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) and
[hayabusa-sample-evtx](https://github.com/Yamato-Security/hayabusa-sample-evtx), with SigmaHQ's rules at `7e5653f`, by
[tests/compare.py](../tests/compare.py). For Zircolite 4.12.0, whose rules are converted beforehand, only rules that both have count.

| Difference | Hits | Cause |
|---|---|---|
| Only in Zircolite and evtx-sigma-checker 0.8.5 | 3,689 | Regular expressions. Chainsaw 2.18.3 has 3,625 of them |
| Not in Chainsaw | 914 | Event 4688, for which its mapping has fewer names |
| Not in Zircolite, nor Chainsaw | 89 | A cleared log. They take `Channel` for the log that says so, and give the rule for important logs instead |
| Not in Zircolite, nor in the checker | 78 | `IntegrityLevel`, which 4688 has under another name |
| Not in the checker | 22 | An identifier in small letters, which the rule has in capitals. There the opposite rule hits |
| Only in Chainsaw | 46 | A rule for Linux on Windows events, and one for deleted keys on a key that was made |
| Only in the checker | 16 | A filter on `Data`, which the checker doesn't see |

The rest are single hits.
