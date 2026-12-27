"""Check the README counts and both ETW operations at SigmaHQ 7e5653f.

Usage: trace.py SIGMA. SIGMA_HITS selects the program, as in program.py.
The events and IDs are made up. No ETW capture is required.
"""

import json
import os
import pathlib
import subprocess
import sys

PROGRAM = pathlib.Path(os.environ.get("SIGMA_HITS", "bazel-bin/cli/sigma_hits")).resolve()
SIGMA = pathlib.Path(sys.argv[1])
MAPPING = ["--kernel-file", "60100=file_access", "--kernel-file", "60101=file_rename"]

cases = [
    ("file_access_win_susp_credential_manager_access", r"C:\Demo\AppData\Roaming\Microsoft\Credentials\test"),
    ("file_access_win_susp_credhist", r"C:\Demo\Microsoft\Protect\CREDHIST"),
    ("file_access_win_susp_crypto_currency_wallets", r"C:\Demo\AppData\Roaming\Bitcoin\wallet.dat"),
    ("file_access_win_susp_dpapi_master_key_access", r"C:\Demo\Microsoft\Protect\S-1-5-21-123\test"),
    ("file_access_win_susp_gpo_files", r"\\Lab\sysvol\Demo\Policies\Test\Registry.xml"),
    ("file_access_win_susp_process_access_browser_cred_files", r"C:\Demo\Google\Chrome\User Data\Test\Cookies"),
    ("file_access_win_teams_sensitive_files", r"C:\Demo\Microsoft\Teams\Cookies"),
    ("file_rename_win_ransomware", None),
]

hunting = [
    ("file_access_win_browsers_chromium_sensitive_files", r"C:\Demo\User Data\Default\History"),
    ("file_access_win_browsers_credential", r"C:\Demo\cookies.sqlite"),
    ("file_access_win_office_outlook_mail_credential", r"C:\Demo\AppData\Local\Comms\UnistoreDB\store.vol"),
    ("file_access_win_susp_gpo_access_uncommon_process", r"\\Lab\sysvol\Demo\Policies\Test\unlisted.txt"),
    ("file_access_win_susp_reg_and_hive", r"C:\Demo\Test.REG"),
    ("file_access_win_susp_unattend_xml", r"C:\Demo\Panther\Unattend.xml"),
    ("file_rename_win_non_dll_to_dll_ext", None),
]

events = []
expected = []
for rule, path in cases + hunting:
    expected.append((len(events) + 1, rule))
    fields = dict(FileName=path) if path else dict(SourceFilename="test.doc", TargetFilename="test.doc.changed")
    if rule == "file_rename_win_non_dll_to_dll_ext":
        fields = dict(SourceFilename="test.bin", TargetFilename="test.DLL")
    event = dict(Provider_Name="Microsoft-Windows-Kernel-File", Channel="Lab", EventID=60100 if path else 60101,
                 Image=r"C:\Demo\Lab.exe", ParentImage=r"C:\Demo\Parent.exe", **fields)
    events.extend([event, dict(event, Provider_Name="Lab"), dict(event, EventID=60101 if path else 60100),
                   dict(event, FileName="other", TargetFilename="other")])
events.append(dict(__end="evtx", records=len(events), status=0))
lines = "".join(json.dumps(event) + "\n" for event in events)


def scan(roots, mapped, windows, refused):
    command = [PROGRAM, "--windows", "--json", *(MAPPING if mapped else []), *[SIGMA / root for root in roots]]
    result = subprocess.run(command, input=lines, capture_output=True, text=True)
    summary = json.loads(result.stderr.splitlines()[-1])
    assert result.returncode == 1 and summary["complete"], summary
    assert summary["rules"] - summary["other_log"] == windows and summary["refused"] == refused, summary
    return [(hit["line"], pathlib.Path(hit["source"]).stem) for hit in map(json.loads, result.stdout.splitlines())]


assert scan(["rules/windows"], False, 2426, 9) == []
hits = scan(["rules/windows"], True, 2426, 1)
assert hits == expected[:len(cases)], hits
for mapped, refused in [(False, 18), (True, 3)]:
    hits = scan(["rules", "rules-emerging-threats", "rules-threat-hunting"], mapped, 2879, refused)
    names = {name for name, _ in cases + hunting}
    trace = [(line, name) for line, name in hits if name in names]
    # The policy file in the first set also satisfies the broader hunting rule.
    policy = next(line for line, name in expected if name == "file_access_win_susp_gpo_files")
    extra = [(policy, "file_access_win_susp_gpo_access_uncommon_process")]
    assert sorted(trace) == (sorted(expected + extra) if mapped else []), trace
controls = len(events) - 1 - len(expected)  # Exclude the end line and the positive cases.
print(f"{len(expected)} trace rules hit their examples and missed {controls} controls.")
