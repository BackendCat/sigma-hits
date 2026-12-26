# sigma-hits

Runs [Sigma](https://sigmahq.io) rules over Windows event logs, on Linux.<br>
**It says of each rule whether it could run at all, so that "no hits" isn't taken for "clean".**

[![proved build](https://github.com/BackendCat/sigma-hits/actions/workflows/proved.yml/badge.svg)](https://github.com/BackendCat/sigma-hits/actions/workflows/proved.yml)
[![platform: x86-64 Linux](https://img.shields.io/badge/platform-x86--64%20Linux-e9a93c)](#install)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

[evtx](https://github.com/BackendCat/evtx) reads the logs, and the rules are [SigmaHQ's](https://github.com/SigmaHQ/sigma) or your own. If this is your first time, start with [Hayabusa](#compared-to), which finds more.

## Example

`Logs` is a copy of `C:\Windows\System32\winevt\Logs`. Here it holds one file, [a Sysmon log from SigmaHQ's tests](https://github.com/SigmaHQ/sigma/tree/7e5653f/regression_data/rules/windows/process_creation/proc_creation_win_certutil_download).

<!-- script -->
```bash
evtx --flat Logs | sigma-hits --windows sigma/rules/windows
```

<!-- output -->
```text
high      Suspicious File Downloaded From File-Sharing Website Via Certutil.EXE
          1 record, 2025-10-25 17:02:36
          first: ar-win-dc.attackrange.local, Logs/Sysmon.evtx, record 11537869, line 1
          rule: sigma/rules/windows/process_creation/proc_creation_win_certutil_download_file_sharing_domains.yml

...
Hits by level: 1 high, 1 medium

Records: 1 read, 2025-10-25 17:02:36 to 2025-10-25 17:02:36 UTC

Rules: 2426
  1155 ran on every record of their log
  1183 had NO RECORD of their log here, 580 of them critical or high
        205  windows/registry_set: Microsoft-Windows-Sysmon/Operational event 13
        161  windows/file_event: Microsoft-Windows-Sysmon/Operational event 11
...
  88 REFUSED, which did not run, 59 of them critical or high
        77  regular expression
...
That a rule didn't hit doesn't mean that nothing happened: only the rules that ran were looked for,
and only in these records. --json gives every hit with its record, and what became of each rule.
```

Half of the rules had nothing to look at, since their logs aren't there. `evtx` writes above this what it couldn't read. If nothing of `evtx` stands there, it broke off.

## Install

You need x86-64 Linux. Each program is one file.

```sh
for p in evtx sigma-hits; do
  curl -LO https://github.com/BackendCat/$p/releases/download/v0.1.0/$p-0.1.0-linux-x86_64.tar.gz
  curl -LO https://github.com/BackendCat/$p/releases/download/v0.1.0/$p-0.1.0-linux-x86_64.tar.gz.sha256
  sha256sum -c $p-0.1.0-linux-x86_64.tar.gz.sha256 && tar -xf $p-0.1.0-linux-x86_64.tar.gz
  sudo install $p-0.1.0-linux-x86_64/$p /usr/local/bin/
done
git clone --depth 1 https://github.com/SigmaHQ/sigma      # the rules, under their own licence
```

To check that GitHub built it: `gh attestation verify sigma-hits-0.1.0-linux-x86_64.tar.gz --repo BackendCat/sigma-hits`.

## What the report tells you

- **NO RECORD of their log**: the log is missing, or nothing wrote it. Many rules need [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) or PowerShell's script block log.
- **COULD NOT HIT**: the log is there, but without a field that the rule needs. `CommandLine` stands here if Windows logged processes without their commands, which is its default.
- **REFUSED**: the rule has something that this program doesn't do. Of SigmaHQ's 2,879 rules for Windows, that is 119, and **77 of these are critical or high**. 99 have a regular expression. Run those with another program.
- **NOT read**, **NOT whole**: a record is broken, or a value in it.

A rule for `process_creation` runs on event 1 of Sysmon and on event 4688 of the Security log. [More on this](docs/meaning.md#which-records-a-rule-sees).

## Hits as data

`--json` writes each hit with its record. A timeline of the serious ones:

<!-- timeline -->
```bash
evtx --flat Logs | sigma-hits --windows --json sigma/rules/windows 2> rules.jsonl |
  jq -r 'select(.level == "critical" or .level == "high") |
    [.record.TimeCreated_SystemTime, .title, (.record.CommandLine // "" | gsub("\\p{C}"; "?"))] | @tsv' | sort
```

`gsub` keeps control characters in a command away from your terminal. `rules.jsonl` says what became of each rule. [All fields](docs/json.md).

| Status | |
|---|---|
| 0 | Each rule for these logs ran, or could not hit. Hits don't change the status. |
| 1 | Rules were refused, as some of SigmaHQ's are. |
| 2 | Records could not be read, there were none, no rule could run on them, or the call is wrong. |
| 3 | Both. |

## Other logs

`--log product=linux,service=auditd` runs the rules for that log on JSON lines from elsewhere. The fields need the names that the rules use, and [a record has to be flat](docs/json.md#records-from-elsewhere).

## Compared to

Tried with SigmaHQ's rules on 85,063 events of public attack samples (2026-12-26):

- **[Hayabusa](https://github.com/Yamato-Security/hayabusa)** has more rules, regular expressions, correlations, a short description of each event and a timeline of the machine.
- **[Chainsaw](https://github.com/WithSecureOpenSource/chainsaw)** also does regular expressions, searches for words, and reads the MFT and registry hives. It took 7 seconds on many cores, this 16 on one. It gave 914 hits fewer on event 4688.
- **[Zircolite](https://github.com/wagga40/Zircolite)** brings its rules, and also reads auditd and Sysmon for Linux.

These find what the rules refused here look for: 3,689 hits in Zircolite, 3,562 of them by one rule. For the other rules, [each difference has a cause](docs/meaning.md#where-other-programs-answer-otherwise). Hayabusa counts the rules whose log is there. None of them lists those that had nothing to look at.

## Guarantees

sigma-hits is written in [Rattle](https://github.com/anthropics/rattle), a language like Rust with a proof checker. A build with proofs checks, for all rules and records once they are read:

- selections and conditions are joined as the rule says, also with `not` and missing fields;
- a rule that is listed as COULD NOT HIT can't hit any record with these fields missing;
- a record with a name twice is refused, and so is a rule file.

The rest is tested, not proved: which rule goes to which log, the modifiers, files and the report. SigmaHQ has 444 real logs with the hits that a rule must have. 426 came out so, and 18 need a refused rule. [Each promise and what holds it](docs/guarantees.md).

## Limits

- No regular expressions, correlations, filters or placeholders (`expand`). Such rules are refused by name. No message texts.
- It uses one processor core: about 20 seconds for 694,067 events of a Windows Server (0.8 GB of JSON), and under 20 MB of memory.
- Rules hit on healthy machines too, on that server 3 of level high.

## Documentation

- [What a hit means, and where a rule runs](docs/meaning.md)
- [What sigma-hits promises](docs/guarantees.md)
- [The JSON output, and records from elsewhere](docs/json.md)
- [Which rule files are read](docs/reading.md)
- [How to build, prove and test](CONTRIBUTING.md)

## License

MIT, see [LICENSE](LICENSE). The licences of others for code in the program are in the archive of each release. SigmaHQ's rules aren't part of it. [Their licence](https://github.com/SigmaHQ/Detection-Rule-License) wants the author named, and `--json` does so.
