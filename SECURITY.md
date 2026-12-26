# Security

sigma-hits reads logs and rules that others may have made. It writes nothing but its output and uses no network. A report is wanted for:

- a rule that doesn't hit though by [docs/meaning.md](docs/meaning.md) it should, while the report says that it ran, above all if a record can be made so on purpose;
- a rule that is listed as COULD NOT HIT and could;
- status 0 for something that wasn't read to its end;
- a text from a record, a rule or the name of a file that changes what a terminal shows in the report;
- a definition in [specs/](specs/Lib.antt) that isn't what a rule means, or a theorem that is empty.

Not a vulnerability: that a file which is made for it takes long. Tell us all the same.

Please use "Report a vulnerability" on the Security tab of the repository, which is private, and don't open a public issue before there is a
fix. Say the version, what you called and what you saw, with made-up records. Only the latest version is maintained.
