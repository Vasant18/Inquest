# Evaluation

`go run ./cmd/inquest-eval -seeds 3 -v` builds each scenario, ingests it through
the same path a real case takes, runs the engine, and scores it against the
truth.

## What is measured

| Column | Meaning |
|---|---|
| Incident | found: an incident cites at least one attacker line; MISSED: none does; `none (right)`: none, and none was due; `N false`: incidents that cite nothing the attacker did |
| Initial access | the incident's way in is the event that let the attacker in |
| Users, Addresses | precision/recall of the principals against the truth, over all matching incidents |
| Direct, Reached, Exposed | precision/recall of each blast-radius ring. A directory the engine grouped stands for the files under it |
| Recovery | host and asset pairs where the engine's snapshot is exactly the truth's; `unsafe` counts picks that hold damage |
| Stray strong findings | strong findings that cite no attacker line |
| Time | analysis time (graph, rules, incidents) |

## Results

`go run ./cmd/inquest-eval -seeds 3 -v`: seeds 1, 2 and 3 of each scenario, run
through the whole path. Cells are precision/recall; `-` means there was
nothing to find and nothing was reported.

| Scenario | Seed | Events | Incident | Initial access | Users | Addresses | Direct | Reached | Exposed | Recovery | Stray strong findings | Time |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| ssh-bruteforce | 1 | 2793 | found | right | 1.00/1.00 | 1.00/1.00 | 1.00/1.00 | - | 1.00/1.00 | 1/1 exact | 0 | 29ms |
| ssh-bruteforce | 2 | 2791 | found | right | 1.00/1.00 | 1.00/1.00 | 1.00/1.00 | - | 1.00/1.00 | 1/1 exact | 0 | 23ms |
| ssh-bruteforce | 3 | 2783 | found | right | 1.00/1.00 | 1.00/1.00 | 1.00/1.00 | - | 1.00/1.00 | 1/1 exact | 0 | 23ms |
| webshell | 1 | 2762 | found | right | 1.00/1.00 | 1.00/0.00 | 1.00/1.00 | - | 1.00/1.00 | 1/1 exact | 0 | 23ms |
| webshell | 2 | 2758 | found | right | 1.00/1.00 | 1.00/0.00 | 1.00/1.00 | - | 1.00/1.00 | 1/1 exact | 0 | 22ms |
| webshell | 3 | 2750 | found | right | 1.00/1.00 | 1.00/0.00 | 1.00/1.00 | - | 1.00/1.00 | 1/1 exact | 0 | 22ms |
| stolen-key-lateral | 1 | 2772 | found | right | 1.00/1.00 | 1.00/1.00 | 1.00/1.00 | 1.00/1.00 | 1.00/1.00 | 2/2 exact | 0 | 22ms |
| stolen-key-lateral | 2 | 2768 | found | right | 1.00/1.00 | 1.00/1.00 | 1.00/1.00 | 1.00/1.00 | 1.00/1.00 | 2/2 exact | 0 | 22ms |
| stolen-key-lateral | 3 | 2760 | found | right | 1.00/1.00 | 1.00/1.00 | 1.00/1.00 | 1.00/1.00 | 1.00/1.00 | 2/2 exact | 0 | 23ms |
| ransomware | 1 | 3028 | found | right | 1.00/1.00 | 1.00/0.50 | 1.00/1.00 | - | - | 1/1 exact | 0 | 26ms |
| ransomware | 2 | 3025 | found | right | 1.00/1.00 | 1.00/0.50 | 1.00/1.00 | - | - | 1/1 exact | 0 | 35ms |
| ransomware | 3 | 3015 | found | right | 1.00/1.00 | 1.00/0.50 | 1.00/1.00 | - | - | 1/1 exact | 0 | 26ms |
| insider | 1 | 2787 | found | - | 1.00/1.00 | 1.00/1.00 | 1.00/1.00 | - | - | - | 0 | 22ms |
| insider | 2 | 2783 | found | - | 1.00/1.00 | 1.00/1.00 | 1.00/1.00 | - | - | - | 0 | 23ms |
| insider | 3 | 2775 | found | - | 1.00/1.00 | 1.00/1.00 | 1.00/1.00 | - | - | - | 0 | 22ms |
| quiet | 1 | 2751 | none (right) | - | - | - | - | - | - | - | 0 | 23ms |
| quiet | 2 | 2747 | none (right) | - | - | - | - | - | - | - | 0 | 22ms |
| quiet | 3 | 2739 | none (right) | - | - | - | - | - | - | - | 0 | 22ms |

Seeds change timing, ports and the number of guesses, so rows of a scenario are
close to identical. About 2,700 to 3,000 events are analysed in 20 to 35 ms
(`docs/numbers.md` has the stage by stage figures).

## Shortfalls

- **The attacker's servers are not always named.** In `webshell` the
  reverse-shell destination (`203.0.113.77`) is in the blast radius as a
  connection, but not among the attacker's addresses (address recall 0.00): one
  connection to an address that is not on the indicator list triggers no rule. In
  `ransomware` the server the encryptor came from (`203.0.113.60`) is likewise
  missing (recall 0.50).
- **The insider was missed until a rule was added for it.** The first run of
  this evaluation had `insider` MISSED on every seed. `archive-and-upload` was
  written for it, and it is found with perfect scores. The scenario and the rule
  were written by the same people, so this is a test that the rule works, not
  evidence that it generalises.
- **A way in was named wrongly** in the first run for both password-guessing
  scenarios: the incident named the first guess, not the login that worked. The
  incident now takes the login that worked.

## Limits of this evidence

- The scenarios and the rules were written by the same people. A scenario shows
  that a rule does what it says, not that real attackers behave as the scenario
  does.
- Each scenario has one attacker and one story. Overlapping attacks, a
  compromised account that is also used legitimately at the same time, and slow
  attacks are not tested.
- The noise is the noise the authors thought of. The quiet scenario passing means
  these particular benign patterns do not raise anything.
- Every file in these scenarios parses. Real logs are messier; the parsers are
  fuzzed separately.

## With the investigator

The investigator is evaluated with scripted models only (see
`docs/investigator.md`): an honest one, a wrong one, and one that obeys text
planted in a log. The checker accepts every claim of the honest model, rejects
every claim of the wrong one, and verifies nothing the obedient one says except a
recovery point that is the engine's own choice, in the checker's words. A real
model has not been run; its results would be reported separately.
