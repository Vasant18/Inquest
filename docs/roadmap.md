# Roadmap

What is not there yet. Nothing here is promised for a date.

| Part | Why it matters | Status |
|---|---|---|
| Settings for the rules' thresholds, and turning a rule off | the thresholds are fixed; a quiet environment or a noisy one wants its own | planned |
| Cases that move | a case remembers absolute paths to the evidence; `verify` could take a folder to look in | planned |
| A case that is private by default | the case folder and `notes.jsonl` follow the umask; they could be mode 700 and 600 | planned |
| A format version in the case | so an upgrade can say whether it reads an old case | planned |
| Signed or anchored case heads | a case verifies against itself; a head hash kept elsewhere would make a rewritten case show | planned |
| Finding the attacker's own servers | a web shell's call-home address or a ransomware payload host is missed unless it is on the indicator list | planned |
| A run against a real model | only scripted models have been run; the checker is tested against honest, wrong and obedient scripts | planned |
| Windows event logs, cloud audit logs | only Linux sources are read | planned |
| Adding new log lines to a case as they arrive | each ingest reads a whole file | planned |
| A published container image | the image is built from the repository | planned |
| Cases kept in an ARK cluster, or sealed with KRYPT | for long retention of sensitive evidence | planned |
| Linux parsers, graph, rules, incidents, the checker, MCP, simulator | | ready (early) |

## Known limits of the evidence for what it does today

- The simulated scenarios and the rules were written together. A perfect row in
  the [evaluation](evaluation.md) shows a rule does what it says, not that real
  attackers behave like the scenario.
- Real logs are messier than simulated ones, and each scenario has one attacker.
- Logs have no proof of integrity before collection. An attacker who can rewrite
  them first can hide.
