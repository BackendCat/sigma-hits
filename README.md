# sigma-hits

Runs [Sigma](https://sigmahq.io) rules over Windows event logs on Linux or macOS.<br>
**Shows which rules could run, so "no hits" doesn't mean "clean".**

[![proved build](https://github.com/BackendCat/sigma-hits/actions/workflows/proved.yml/badge.svg)](https://github.com/BackendCat/sigma-hits/actions/workflows/proved.yml)
[![Linux and macOS](https://img.shields.io/badge/platform-Linux%20%7C%20macOS-e9a93c)](#install)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

Use [evtx](https://github.com/BackendCat/evtx) with [SigmaHQ's rules](https://github.com/SigmaHQ/sigma) or your own.

## Example

[Setup](#proved-build) comes first.

`Logs` is a copy of `C:\Windows\System32\winevt\Logs`. Here it holds one file, [a Sysmon log from SigmaHQ's tests](https://github.com/SigmaHQ/sigma/tree/7e5653f/regression_data/rules/windows/process_creation/proc_creation_win_certutil_download). evtx writes its own summary to `evtx.txt`.

<!-- output of the next script -->
```text
$ evtx --flat Logs 2> evtx.txt | sigma-hits --windows sigma/rules/windows
high      Suspicious File Downloaded From File-Sharing Website Via Certutil.EXE
          1 record, 2025-10-25 17:02:36
          first: ar-win-dc.attackrange.local, Logs/Sysmon.evtx, record 11537869, line 1
          rule: sigma/rules/windows/process_creation/proc_creation_win_certutil_download_file_sharing_domains.yml

medium    Suspicious Download Via Certutil.EXE
          1 record, 2025-10-25 17:02:36
          first: ar-win-dc.attackrange.local, Logs/Sysmon.evtx, record 11537869, line 1
          rule: sigma/rules/windows/process_creation/proc_creation_win_certutil_download.yml

Hits by level: 1 high, 1 medium

Records: 1 read, 2025-10-25 17:02:36 to 2025-10-25 17:02:36 UTC

Rules: 2426
  1198 ran on every record of their log
  1219 had NO RECORD of their log here, 612 of them critical or high
        206  windows/registry_set: Microsoft-Windows-Sysmon/Operational event 13
        167  windows/file_event: Microsoft-Windows-Sysmon/Operational event 11
...
```

With `--windows`, each `evtx --flat` run must [end with its count and status](docs/json.md#windows-input). You can join complete runs. A missing end, wrong count or evtx error puts a warning first. Even with a correct count, an event marked as damaged sets the input error bit. You still see hits from the events received.

The evtx 1.0.0 command below can skip linked folders and files named exactly `.evtx` without an error. Pass those paths directly to evtx. The count covers only events it read.

## Install

The proved build is for x86-64-v3 Linux.
[Mac, ARM Linux and older PCs](docs/portable.md) have optional `-unproved` downloads.
Unproved means this build lacks Rattle's compiler proof.
Sign in with `gh auth login`. Set `file` as in [Download and check](docs/portable.md#download-and-check), then run
`gh attestation verify "$file" --repo BackendCat/sigma-hits --source-ref refs/tags/v0.3.1 --signer-workflow BackendCat/sigma-hits/.github/workflows/unproved.yml`.

### Proved build

Run in an empty folder on x86-64-v3 Linux:

<!-- script -->
```bash
mkdir Logs sigma &&
  curl -fLO "https://github.com/BackendCat/evtx/releases/download/v1.0.0/evtx-1.0.0-linux-x86_64.tar.gz{,.sha256}" &&
  curl -fLO "https://github.com/BackendCat/sigma-hits/releases/download/v0.3.1/sigma-hits-0.3.1-linux-x86_64.tar.gz{,.sha256}" &&
  sha256sum -c evtx-1.0.0-linux-x86_64.tar.gz.sha256 sigma-hits-0.3.1-linux-x86_64.tar.gz.sha256 && tar -xf evtx-1.0.0-linux-x86_64.tar.gz && tar -xf sigma-hits-0.3.1-linux-x86_64.tar.gz &&
  curl -fLo Logs/Sysmon.evtx https://raw.githubusercontent.com/SigmaHQ/sigma/7e5653f48a85fd2e12f79f2ead7451776e49dce0/regression_data/rules/windows/process_creation/proc_creation_win_certutil_download/19b08b1c-861d-4e75-a1ef-ea0c1baf202b.evtx &&
  curl -fL https://github.com/SigmaHQ/sigma/archive/7e5653f48a85fd2e12f79f2ead7451776e49dce0.tar.gz | tar -xz --strip-components=1 -C sigma &&
  PATH=$PWD/evtx-1.0.0-linux-x86_64:$PWD/sigma-hits-0.3.1-linux-x86_64:$PATH &&
  evtx --flat Logs 2> evtx.txt | sigma-hits --windows sigma/rules/windows
```
<!-- status 1 -->

The status is 1 because 9 rules were refused. To install both programs:

```sh
sudo install evtx-1.0.0-linux-x86_64/evtx sigma-hits-0.3.1-linux-x86_64/sigma-hits /usr/local/bin/
```

After `gh auth login`, run `gh attestation verify sigma-hits-0.3.1-linux-x86_64.tar.gz --repo BackendCat/sigma-hits`.

## What the report tells you

- **Hits by level** counts rules that hit. One rule can hit many records.
- **NO RECORD of their log** means no event met the rule's log requirements. The log can be present and lack the right event ID or provider. Many rules need [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) or PowerShell's script block log.
- **COULD NOT HIT** means a required field was missing or empty. By default Windows omits `CommandLine` when logging processes.
- **REFUSED** rules did not run. Find the file, line, column and reason below the counts. In a file with several rules, `#2` means the second one.
- **NOT read** or **NOT whole** means a broken record or value.
- **HIDDEN** means an event that the log's own list leaves out, perhaps since somebody removed it. evtx 0.1.0 calls it NOT whole.

[`process_creation`](docs/meaning.md#which-records-a-rule-sees) covers Sysmon event 1 and Security event 4688.

## Which rules load

At [SigmaHQ 7e5653f](https://github.com/SigmaHQ/sigma/tree/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows),
`--windows` accepts **2,417 of 2,426** rules in `rules/windows`.
Seven file access rules and one rename rule need tracing.
If you have a Kernel-File trace with known operation IDs and the fields the rules use,
[map those IDs](docs/meaning.md#file-access-and-rename) to load **2,425**.
The last rule needs quotes around both `'00000429'` and `'00050429'`.
A rule can load and still have no records to check.

Across `rules`, `rules-emerging-threats` and `rules-threat-hunting`,
2,861 of 2,879 Windows rules load by default and 2,876 with both operations.
Two high rules need the site's list of domain controllers.

## Hits as data

Use lowercase levels. A missing or unknown level becomes `no level` and stops this timeline.

<!-- timeline -->
```bash
set -o pipefail
evtx --flat Logs | sigma-hits --windows --json sigma/rules/windows 2> rules.jsonl |
  jq -r 'if .level=="no level" then error(.source) else select(.level=="critical" or .level=="high") end |
    [.record.TimeCreated_SystemTime, .title, .author, (.record.CommandLine // "" | gsub("\\p{C}"; "?"))] | @tsv' | sort
```

`gsub` replaces control characters from commands. [rules.jsonl](docs/json.md) lists rule outcomes and input errors. Check its final summary.

| Status | Meaning |
|---|---|
| 0 | Each rule for these records ran or could not hit. Hits don't change the status. |
| 1 | Rules were refused. |
| 2 | Input was incomplete, damaged, unreadable or empty, no rule could run, the call was wrong or the report could not be written. If there is no message, check the output pipe and disk space. |
| 3 | Both 1 and 2. |

## Other logs

`--log product=linux,service=auditd` runs rules for that log on [flat JSON lines](docs/json.md#records-from-elsewhere). Use the field names in the rules.

## Compared to

On 85,063 public attack events, 0.3.0 and 0.2.0 gave the same 9,342 hits across those three folders.
With channel filters off, Hayabusa 4.6.0 found 2,085 [Windows pairs](docs/meaning.md#raw-windows-rules) we missed and missed 884 we found.

Counting each rule, record number and second once across paths gave 3,690 new hits in 0.2.0.
One rule, Metasploit SMB Authentication, accounts for 3,562.

- **[Hayabusa](https://github.com/Yamato-Security/hayabusa)** adds correlations, event descriptions and a timeline. With the converted rules that it ships, it found all 3,690.
- **[Chainsaw](https://github.com/WithSecureOpenSource/chainsaw)** also searches MFT and registry hives. With the mapping that it ships, it missed 64 of the 3,690, all on Security event 4688, which has other field names.
- **[Zircolite](https://github.com/wagga40/Zircolite)** found all 3,690 on shared rule IDs. It also reads Linux logs.

[How we compared the hits](docs/meaning.md#where-other-programs-answer-otherwise). Hayabusa counts rules whose log is present. This program also names the rules left without records.

## Use it as a library

`sigma::wildcard` matches code points. The proof says its answer equals the final cell of the
[matching table](specs/Lib.antt). Tests check the meaning of `*` and `?` against Python.
The API may change. [Build this example](docs/library.md).

In `MODULE.bazel`

```python
bazel_dep(name = "rattle")
bazel_dep(name = "sigma_hits")
```

In `src/main.rs`

```rust
fn main() {
    let pattern = [97, 1114113]; // a*
    println!("{}", sigma::wildcard(&pattern, &[97, 98])); // ab
    println!("{}", sigma::wildcard(&pattern, &[98, 97])); // ba
}
```

## Guarantees

sigma-hits is written in [Rattle](https://github.com/anthropics/rattle), a language like Rust with a proof checker. The proofs cover these properties.

- Once rules and records are read, the matcher combines conditions as written, including `not` and missing fields.
- The search of a compiled regular expression says yes exactly when some position ends a match. How the text of the expression becomes that form is tested, and so are the two shortcuts before the search.
- A [COULD NOT HIT](docs/meaning.md#could-not-hit) rule cannot match within the observed limits on absent and empty fields.
- Duplicate names in records and rule files cause refusal.
- The counter checks each run separately and remembers earlier count errors.

Tests cover line recognition, routing, modifiers, files and reporting. All 444 scored SigmaHQ test logs gave the expected hit counts. [What each proof and test covers](docs/guarantees.md).

## Limits

- [Regular expressions](docs/meaning.md#regular-expressions) search by character. Word, digit and space tests use ASCII. No backreferences or lookaround. [Size limits](docs/reading.md#rules) apply after expanding counts.
- No correlations, filters, placeholder expansion or message texts. No trace capture or ETL decoding.
- On 694,067 Windows Server events, 0.3.0 took 41.4 CPU seconds and 0.2.0 took 41.9 (medians of six paired runs on a shared Linux host). The reader reported damage on two parts of a split log. The program kept the warning.
- Three high rules hit on the server baseline. The rules with regular expressions added 15 medium hits on the WSMan provider.

## Documentation

- [What a hit means, and where a rule runs](docs/meaning.md)
- [What sigma-hits promises](docs/guarantees.md)
- [The JSON output, and records from elsewhere](docs/json.md)
- [Which rule files are read](docs/reading.md)
- [How to build, prove and test](CONTRIBUTING.md)

## License

[MIT](LICENSE). Release archives include third-party licences. Keep SigmaHQ [credits](https://github.com/SigmaHQ/Detection-Rule-License) with hits. Only `--json` includes authors.

AI agents (Claude and Codex) wrote the code, the proofs and the texts. [docs/guarantees.md](docs/guarantees.md) says what is proved, what is tested and what is trusted.
