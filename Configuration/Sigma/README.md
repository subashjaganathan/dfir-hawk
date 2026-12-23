# Sigma rules

Put [Sigma](https://sigmahq.io) rules here, in any subfolder. On every `hawk import`,
Hawk runs them against the imported event logs and adds matches to **Findings**.
It works offline.

`hawk/` holds four starter rules. For wider coverage, download a release from
[SigmaHQ/sigma](https://github.com/SigmaHQ/sigma/releases) and copy its
`rules/windows` folder here. SigmaHQ rules carry their own licence (DRL 1.1), so they
are not bundled. The rule author is shown in each finding.

## Supported

| Part | Supported |
|---|---|
| Log sources | `security`, `system`, `application`, `sysmon`, `powershell`, `windefend`, `taskscheduler`, `wmi`, `bits-client`, RDP session manager, and the Sysmon and PowerShell categories |
| Process creation | Sysmon 1, and Security 4688 when the rule needs only fields 4688 has |
| Modifiers | `contains` `startswith` `endswith` `all` `re` `cidr` `exists` `cased` `windash` `lt` `lte` `gt` `gte` `base64` `base64offset` `utf16le` `wide` |
| Conditions | `and` `or` `not`, parentheses, `1 of x*`, `all of x*`, `1 of them`, `all of them` |

Anything else (correlation, aggregation, other modifiers) makes Hawk **skip the rule and
say so** in the import log.

## Limits

- Rules see only the event IDs Hawk imports, a curated list per channel in
  `EvtxParser.cs`. A rule for any other event ID loads but cannot match.
- 4688 has a command line only if that audit setting was on.
- One finding is written per rule, with the first five matching events.
