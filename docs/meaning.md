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
- `file_access` and `file_rename` require [trace operation IDs](#file-access-and-rename).

With `--log`, a rule runs if everything in its `logsource` is so in what you gave. With `--any-log`, all run on everything.

### File access and rename

The taxonomy gives the same ETW provider for both operations. It gives no
event IDs. Both categories stay refused until you identify their events.
Use the mapping only if the IDs have one meaning across your input.
This program cannot capture a trace, decode ETL or supply missing fields.

For example, suppose a test trace uses **made-up** IDs 60100 for access
and 60101 for rename. With events in [Windows input format](json.md#windows-input),
including the end line, the call is

```sh
sigma-hits --windows --kernel-file 60100=file_access --kernel-file 60101=file_rename sigma/rules/windows < trace.jsonl
```

- Replace both numbers with IDs from your trace schema. Repeat the option
  for each ID. Each must occur once, in decimal from 0 through 65535,
  without a sign or extra zeros. An operation left out stays refused.
- Before adding field names, the program looks for `Provider_Name` exactly
  equal to `Microsoft-Windows-Kernel-File` and the mapped `EventID` as an
  integer or the same digits in a string. A rule's `service` still restricts
  the channel. Other providers in the stream keep their usual routing.
- Check the fields in each rule, including exclusions. An access rule
  can need `FileName`, `Image` and `ParentImage`. A rename rule can need
  `SourceFilename` and `TargetFilename`. Missing fields can disable a
  filter under `not`. Check the report for missing fields.
- For flat records you already separated by operation,
  `--log product=windows,category=file_access` runs each applicable rule on
  every input record. This mode trusts your classification and expects no end line.

Try both operations in an empty directory. Both records have the name
the rule asks for. Only the first is an access, so expect one hit on
line 1 and status 0.

<!-- trace example -->
```bash
cat > read.yml <<'RULE'
title: Read a report
logsource: {product: windows, category: file_access}
detection:
    report:
        FileName|endswith: '.pdf'
    condition: report
RULE
sigma-hits --windows --json --kernel-file 60100=file_access --kernel-file 60101=file_rename read.yml <<'EVENTS'
{"Provider_Name":"Microsoft-Windows-Kernel-File","EventID":60100,"FileName":"Report.PDF"}
{"Provider_Name":"Microsoft-Windows-Kernel-File","EventID":"60101","FileName":"Report.PDF"}
{"__end":"evtx","records":2,"status":0}
EVENTS
```

## Names of fields

Names are compared exactly, with case. For Windows events, these names are added, if the event doesn't have them already:

- `NewValue` for `New Value`, as Defender's log has it. Removing spaces preserves the value, including a number, boolean or null.
- `Operation` for `UserData.Operation_ClientFailure.Operation`, and so on;
- `Data` for `Data[0]`, `Data[1]` and so on together, one on each line.

If a field stands twice in an event, `evtx` names the second `Name#2`, and a rule for `Name` sees the first. `evtx` marks an event with `__partial` if it
couldn't give it whole, or if it was hidden behind another: somebody removed it, or put it there. From version 0.2.0 on it marks an
event inside another one with `__hidden`, and `__partial` is for damage only. Rules run on these events too and don't see the marks.
The report counts both marks, and says at each rule how many of its hits have them. With `--json` they stand in `record`.

`evtx --recover` also gives old events from unused space, with `__source` `slack`. They can be copies or come from another log. The report doesn't
count them apart, so look at `__source` in `--json` before you rely on such a hit. Rules don't see `__source`.

When `UserData.LogFileCleared.Channel` is present, rules see its value as `Channel`. Routing still uses the original `Channel`.

## Values

- Text is compared whole, and capital and small letters are the same unless the rule says `cased`.
- `*` is any text, also none, and `?` is one character. `\*`, `\?` and `\\` are these characters themselves. Any other `\` is just that.
- A number, `true` or `false` in a rule matches the same in the record, and also text that is spelled so. `7` doesn't match `07`.
- Wildcards, modifiers for text and regular expressions see a number, `true` or `false` in the record as it is spelled in JSON. `EventID: '46*'` and
  `EventID|re: '^46'` match 4624. The number `-0` is normalized to `0`. Words without a field name look at texts only.
- `null` matches a field that is missing or null. `''` matches a field that is there and empty.
- `F|exists: false` matches only a missing field. `F|exists: true` includes empty text and JSON null.
- Other field tests fail on a missing field. Their negation succeeds.
  For example, `not` of a test for `Image` ending in `.exe` succeeds if `Image` is absent.

The choice to match a missing field with `null` is specific to this backend.
To match only an explicit JSON null, put `F: null` and `F|exists: true` in the same selection.

A list of values means any of them, or all with `|all`. A map means all of its lines. A list of maps means any. Words without a field name are
looked for inside each text of the record, but not in names of fields, nor in `__file`, `__offset`, `__id` and `__written`, which `evtx` adds.

| Modifier | |
|---|---|
| `contains`, `startswith`, `endswith`, `all`, `cased`, `exists` | As in the specification |
| `windash` | `-`, `/` and three longer dashes are the same everywhere in the text |
| `cidr` | An address in this block, IPv4 or IPv6. A field that is no address fails |
| `fieldref`, `fieldref\|contains` | Compares two fields of the record |
| `base64\|contains`, `base64offset\|contains`, with `wide` or `utf16le` before them | Looks for the encoded text |
| `re` with `i`, `m`, `s` or `all` | [Search for a regular expression](#regular-expressions) |

All others are refused, as are these in other combinations.

In a condition, `not` binds before `and`, and `and` before `or`. `1 of them` and patterns such as `all of filter_*` leave out selections that begin with `_`.
A pattern without any selection is an error. A list of conditions means any of them.

One rule gives at most one hit on one record.

## Regular expressions

`CommandLine|re: 'cat'` finds `cat` in `bobcat`, and misses `Cat`. Use
`CommandLine|re|i: '^cat$'` for the whole value without regard to case.
A key of `'|re'` searches each text value separately. It cannot cross from
one field to another. With `all` each pattern needs a match. They can be
in different fields for a keyword search. A missing field fails, even
for an expression that accepts empty text. A bad pattern refuses the
whole rule, including under `not` and in unused selections.

The unit is one Unicode scalar. A letter and a combining mark take two
places. There is no normalization. The positions are the gaps before,
between and after the characters. A hit needs some start and end, which
may be the same gap.

- A literal or class consumes one matching character. `.` skips only LF.
  With `s` it takes LF too. CR is an ordinary character.
- `^` and `$` take no space. They require the start and end of the value.
  Even a final LF counts. With `m`, `^` also holds just after each LF
  and `$` just before it. To allow CRLF use `\r?$` with `m`.
- `\w` means ASCII letters, digits and underscore. `\d` means `[0-9]`.
  `\s` means space and codes 9 through 13. Capitals invert these tests.
  `\b` needs a word character on exactly one side, `\B` the opposite.
  Outside the text counts as nonword. A word test stays ASCII with `i`.
- `i` compares single characters by the Unicode 16 case folds in
  [the table](../rules/src/fold.rt). Apply it to literals and ranges
  before negating a class. The Kelvin sign matches `k`. The two forms
  of sharp s agree with each other, but neither matches two letters `ss`.
- Juxtaposition requires adjacent matches, `|` either arm. Groups `(...)`
  and `(?:...)` have the same effect. `*` allows any finite number of
  adjacent copies, `+` at least one and `?` at most one. `{n}`, `{n,}` and
  `{n,m}` count copies. A lazy suffix `?` changes no yes or no answer.

Use single quotes in YAML to pass backslashes through. Leading `(?ims)`
flags or a subset work too. Escapes include punctuation, `\n`, `\r`
and `\t`. A closing square bracket outside a class is literal. There
are no backreferences, lookarounds, class operations, property escapes
or scoped flags. Unsupported syntax and [limits](reading.md#rules)
give a reason at the rule.

### What other engines mean

[Sigma](https://sigmahq.io/sigma-specification/specification/sigma-appendix-modifiers.html)
and [pySigma](https://sigmahq-pysigma.readthedocs.io/en/stable/reference/modifiers.html)
give `re` a case-sensitive default and describe `i`, `m` and `s`.
[Backends](https://sigmahq-pysigma.readthedocs.io/en/latest/reference/backends.html)
supply their own expressions and flags. This leaves no common Unicode table.

- [Kusto](https://learn.microsoft.com/en-us/kusto/query/regex) uses Unicode
  word, boundary, digit and space tests by default.
- [Splunk regex](https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.6/search-commands/regex)
  searches unanchored with PCRE. In [PCRE](https://www.pcre.org/current/doc/html/pcre2pattern.html)
  Unicode properties are a separate option from UTF. Without them the
  shorthand classes normally use ASCII.
- [Elasticsearch regexp](https://www.elastic.co/docs/reference/query-languages/query-dsl/regexp-syntax)
  matches a whole term. Lucene has no `^` or `$` anchors.
- SQLite needs a function for `REGEXP`. [Zircolite](https://github.com/wagga40/Zircolite/blob/master/docs/Internals.md)
  uses [Python regular expressions](https://docs.python.org/3/library/re.html),
  whose text classes are Unicode by default.

We ran these probes on a JSON process event. Each test had its own
delimiters in `CommandLine`. Zircolite got SQL with inline flags.

| Test | sigma-hits | Hayabusa 4.6.0 | Chainsaw 2.18.3 | Zircolite 4.12.0 |
|---|---|---|---|---|
| `\w` on U+00E9, `\b` between `=` and U+00E9 | no | yes | yes | yes |
| `\d` on U+0663, `\s` on U+00A0 | no | yes | yes | yes |
| `.` on U+00E9 | yes | yes | yes | yes |
| U+00C9 on U+00E9 with `i` | yes | yes | yes | yes |
| `ss` on sharp s with `i` | no | no | no | no |
| `x` on `X` by default, dot across LF by default | no | no | no | no |
| Middle line with `re\|m`, dot across LF with `re\|s` | yes | yes | rule refused | yes inline |
| Same with `(?m)` and `(?s)` | yes | yes | yes | yes |
| `last$` on `last` followed by LF | no | yes | no | yes |

Hayabusa's reported value lost the final LF and showed a space in place
of vertical tab. Its answer includes the way it reads the event. Use
explicit ranges for rules where the distinction matters.

## COULD NOT HIT

For each field of a rule, the program notes whether any record of the log had it, and whether it was ever more than an empty text. A rule is listed if it can't be
true on any such record, whatever stands in the other fields. That is [proved](guarantees.md). The other way round it is no promise: a rule that isn't listed
may still be unable to hit, for example since a program version has other values.

## Where other programs answer otherwise

### Raw Windows rules

We ran Hayabusa 4.6.0 on SigmaHQ's original `rules/windows` at `7e5653f`
with channel filters off and all event IDs enabled. This uses different
rules and settings from the converted comparison below. A pair is one
rule ID on one file, record number and UTC second. See
[`compare.py --hayabusa`](../tests/compare.py).

| Input | Both | Only here | Only Hayabusa |
|---|---:|---:|---:|
| Two attack collections below | 7,491 | 884 | 2,085 |
| [Server 2022](https://github.com/NextronSystems/evtx-baseline/releases/tag/v0.8.5) | 75 | 0 | 71,334 |
| Server 2022 with Active Directory | 783 | 15 | 186,918 |

The last run used two parts of a large Sysmon file. The reader reported
damage. The comparison covers the events received.

- Outside our channel, event ID or registry operation were 1,951 attack,
  71,334 server and 186,918 Active Directory pairs in Hayabusa.
  These counts measure differences in routing. They do not tell whether
  anything harmful happened.
- Adding the 4688 aliases above in JSON replay recovered 792 attack pairs
  and 15 Active Directory pairs in Hayabusa. Adding `NewValue` recovered
  three Defender pairs on attack logs.
- On 89 System 104 events the rule changed. A test rule on the original
  EVTX matched `Channel: System` in Hayabusa on all 89. Here we route on
  System but match `Channel` against the cleared log. Removing the cleared
  name switched all 89 to the other rule. Neither rule hit in Hayabusa's
  JSON replay of those events.
- The other 45 pairs in Hayabusa had a space after `NtLmSsp`. Its JSON
  replay matched with or without that space. Here only the spelling
  without the space matched. List both spellings to accept either.

### Rules added in 0.2.0

Compared on 85,063 events of [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) and
[hayabusa-sample-evtx](https://github.com/Yamato-Security/hayabusa-sample-evtx), with SigmaHQ's rules at `7e5653f`, using the key from
[tests/compare.py](../tests/compare.py). For Zircolite 4.12.0, whose rules are converted beforehand, only rules that both have count.

The new rules gave 3,739 hits. Count each rule, record number and UTC
second once across copies of logs and there are 3,690. Of these, 3,689
come from regular expressions. One is a Security 4765 event in three
files. The rule now loads because the empty value of `SidHistory` in its
other branch is read as `null`.

| New rules only | In both | Only here | Only there |
|---|---:|---:|---:|
| Zircolite 4.12.0 | 3,690 | 0 | 0 |
| Chainsaw 2.18.3 | 3,626 | 64 | 0 |
| Hayabusa 4.6.0, SigmaHQ's own files | 3,626 | 64 | 85 |
| Hayabusa 4.6.0, the converted rules that it ships | 3,690 | 0 | 30 |

- We gave Chainsaw its `sigma-event-logs-all.yml` mapping and Hayabusa
  the raw Sigma files with all channels and event IDs enabled. Zircolite
  had 100 of the 101 rule IDs in its Windows conversions.
- For the 101 source rules we found 164 shipped conversions with a
  `derived` link. Matching file name and title recovered all 3,690 pairs,
  including the copy command. The 30 extra pairs belong to two other
  rules with a link to these sources. The full sigma-hits scan found
  all 30 under their own titles, 27 for the Csc.EXE hunting rule and
  three for LOL-Binary Copied From System Directory.
- With SigmaHQ's own files all 64 were Security 4688. The counts were 27 for dynamic compilation,
  20 for long PowerShell commands, 16 for special characters in PowerShell
  and one for a registry import. We replayed the records as JSON.
  Adding `NewProcessName` as `Image` recovered all 64 in Hayabusa and
  37 in Chainsaw. The other 27 lacked a parent name. Their rule excludes
  certain parents under `not`. Giving Chainsaw an empty `ParentImage`
  recovered the 27. Here a missing field fails the parent test.
- The 85 were from one Application keyword rule on Security (47),
  PowerShell (30) and Defender (8). We keep that rule on Application.
  Chainsaw refused it.
- On the healthy server the new hits were 15 instances of the WSMan provider
  in event 600. Hayabusa and Zircolite found all 15. Chainsaw found none
  with its supplied mapping. Replaying with the strings joined and `Data`
  mapped to that field recovered all 15.

Earlier comparisons of rules already supported in 0.1.0 included these
differences. The checker here is evtx-sigma-checker 0.8.5.

| Difference | Hits | Cause |
|---|---|---|
| Not in Chainsaw | 914 | Event 4688, for which its mapping has fewer names |
| Not in Zircolite, nor Chainsaw | 89 | A cleared log. They take `Channel` for the log that says so, and give the rule for important logs instead |
| Not in Zircolite, nor in the checker | 78 | `IntegrityLevel`, which 4688 has under another name |
| Not in the checker | 22 | An identifier in small letters, which the rule has in capitals. There the opposite rule hits |
| Only in Chainsaw | 46 | A rule for Linux on Windows events, and one for deleted keys on a key that was made |
| Only in the checker | 16 | A filter on `Data`, which the checker doesn't see |
