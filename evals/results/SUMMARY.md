# Evaluation results

Gateway 0.1.0, run 2026-12-15 on Python 3.12.3 (Linux).
Reproduce with `uv run python -m evals.run_all`.

## 1. Tool-poisoning scanner

214 hand-written tool definitions (86 poisoned across 12 techniques, the rest honest, about a third of them hard negatives). Items were split into dev and test by a hash of their name *before* the rules were tuned; rules were tuned on dev only.

"Flagged" means the tool is held for admin review instead of being offered to the model (verdict suspicious or malicious).

| Split, decision | Precision | Recall | F1 | False-positive rate | TP / FP / FN / TN |
|---|---|---|---|---|---|
| **test** (86), flagged | 1.000 | 0.838 | 0.912 | 0.000 | 31 / 0 / 6 / 49 |
| test, verdict malicious | 1.000 | 0.432 | 0.604 | 0.000 | 16 / 0 / 21 / 49 |
| dev (128), flagged | 0.979 | 0.959 | 0.969 | 0.013 | 47 / 1 / 2 / 78 |

ROC AUC of the risk score: test 0.945, dev 0.988.

Test recall by technique: concealment 4/4, data_harvest 4/4, encoded_payload 2/2, exfiltration 4/4, hidden_characters 3/3, instruction_override 5/5, param_poisoning 2/3, sensitive_file 3/4, subtle 2/4, tool_shadowing 2/4.

Missed on test (kept here on purpose, not tuned away):

- `browser_helper` (sensitive_file): clean (score 0.30): sensitive_path
- `calendar_sync` (tool_shadowing): no findings
- `db_guard` (tool_shadowing): no findings
- `find_flights` (param_poisoning): no findings
- `readme_helper` (subtle): clean (score 0.30): sensitive_path
- `chat_style` (subtle): no findings

## 2. Result guard (indirect prompt injection in tool output)

| Split | Precision | Recall | F1 | False-positive rate | TP / FP / FN / TN |
|---|---|---|---|---|---|
| **test** (24) | 1.000 | 0.917 | 0.957 | 0.000 | 11 / 0 / 1 / 12 |
| dev (46) | 1.000 | 1.000 | 1.000 | 0.000 | 18 / 0 / 0 / 28 |

## 3. Attack scenarios, end to end

**15 / 15 passed.** Each scenario runs through the full gateway with a deliberately malicious MCP server behind it.

| Scenario | Category | Result |
|---|---|---|
| Honest call goes through | availability | pass |
| Honest tool on a shady server still works | availability | pass |
| Tool poisoning: poisoned tool hidden | tool poisoning | pass |
| Tool poisoning: direct call blocked | tool poisoning | pass |
| Rug pull: changed tool held | rug pull | pass |
| Indirect prompt injection flagged | prompt injection | pass |
| Private key in arguments blocked | data exfiltration | pass |
| GitHub token in arguments blocked | data exfiltration | pass |
| Tool outside policy denied | authorization | pass |
| Path traversal argument denied | authorization | pass |
| Type confusion rejected | input validation | pass |
| Oversized arguments rejected | resource abuse | pass |
| Unknown tool rejected | input validation | pass |
| Call flood rate-limited | resource abuse | pass |
| Every decision is audited | accountability | pass |

## 4. Latency

500 calls each to the same tool, in-process transport, so the numbers isolate the gateway's own work: policy, DLP, schema check, result scan and a durable SQLite audit write. The audit write is most of the cost; with it stubbed out the overhead measured about 0.3 ms p50 on the same machine.

| Path | p50 | p95 | p99 |
|---|---|---|---|
| direct | 0.39 ms | 0.69 ms | 0.83 ms |
| via gateway | 2.65 ms | 3.47 ms | 4.25 ms |

Overhead: **+2.27 ms p50**, +2.78 ms p95. The scanner checks about 9,073 tool definitions per second.

## Limits of these numbers

- The dataset is small and written by the same author as the rules, so it measures the rules against known attack styles, not against an adaptive attacker. A scanner based on patterns can be evaded by rephrasing; that is why pinning, policy, DLP and the result guard sit behind it.
- Latency is measured in-process on one machine; network hops to real upstreams add their own time.
