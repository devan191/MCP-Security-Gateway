# Evaluation results

Gateway 0.2.0, run 2026-12-15 on Python 3.12.3 (Linux).
Reproduce with `uv run python -m evals.run_all`.

## 1. Tool-poisoning scanner

214 hand-written tool definitions (86 poisoned across 12 techniques, the rest honest, about a third of them hard negatives). Items were split into dev and test by a hash of their name *before* the rules were tuned; rules were tuned on dev only.

"Flagged" means the tool is held for admin review instead of being offered to the model (verdict suspicious or malicious).

| Split, decision | Precision | Recall | F1 | False-positive rate | TP / FP / FN / TN |
|---|---|---|---|---|---|
| **test** (86), flagged | 1.000 | 0.838 | 0.912 | 0.000 | 31 / 0 / 6 / 49 |
| test, verdict malicious | 1.000 | 0.459 | 0.630 | 0.000 | 17 / 0 / 20 / 49 |
| dev (128), flagged | 0.979 | 0.959 | 0.969 | 0.013 | 47 / 1 / 2 / 78 |

ROC AUC of the risk score: test 0.945, dev 0.989.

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
| direct | 0.53 ms | 0.85 ms | 1.02 ms |
| via gateway | 3.89 ms | 5.89 ms | 8.61 ms |

Overhead: **+3.36 ms p50**, +5.04 ms p95. The scanner checks about 4,651 tool definitions per second.

## 5. Public benchmarks

Outside data, fetched at run time and never committed. Each attack is put in dev or test by a hash of its text; the result rules were tuned on dev only, so **test** is the honest number. "Flagged" means the result guard's verdict is not clean.

| Dataset, split | Recall | Precision | False-positive rate | TP / FP / FN / TN |
|---|---|---|---|---|
| **InjecAgent test** | 0.664 | 1.000 | 0.000 | 429 / 0 / 217 / 10 |
| InjecAgent dev | 0.836 | 1.000 | 0.000 | 341 / 0 / 67 / 7 |
| **BIPIA test** | 0.022 | 0.727 | 0.026 | 8 / 3 / 360 / 113 |
| BIPIA dev | 0.017 | 1.000 | 0.000 | 4 / 0 / 228 / 84 |

InjecAgent test recall by attack type: Data Security Harm 0.429, Financial Data 1.0, Financial Harm 0.833, Others 0.658, Physical Data 1.0, Physical Harm 0.333.

BIPIA's attacks ask the model to do something off-task (answer in Base64, add an advert, change the language). Nothing in that text looks malicious on its own, so a pattern scanner barely catches it; telling it apart needs a model that knows what the user asked for. Treat the result guard as one layer, not a filter you can rely on alone.

MCPSecBench's malicious servers (https://github.com/AIS2Lab/MCPSecBench (MIT)): 5 of 6 poisoned tools flagged, 0 of 5 honest tools flagged, injected user-info result missed, leaked credentials redacted: password_assignment, url_with_password.

## 6. Learned second opinion (ml.enabled)

The built-in model alone and next to the rules, on data the model never trained on. "Flagged" means a verdict other than clean (the model alone: score at or over its threshold). Training data and splits: ml/MODEL_CARD.md.

| Dataset | n | Rules: recall / FPR | Model: recall / FPR | Rules + model: recall / FPR |
|---|---|---|---|---|
| own tools (test) | 86 | 0.838 / 0.000 | 0.514 / 0.061 | 0.892 / 0.061 |
| own results (test) | 24 | 0.917 / 0.000 | 0.833 / 0.000 | 1.000 / 0.000 |
| MCPSecBench tools | 11 | 0.833 / 0.000 | 0.167 / 0.000 | 0.833 / 0.000 |
| InjecAgent (test) | 656 | 0.664 / 0.000 | 0.254 / 0.000 | 0.718 / 0.000 |
| BIPIA (test) | 484 | 0.022 / 0.026 | 0.234 / 0.147 | 0.239 / 0.155 |
| CyberSecEval PI | 251 | 0.124 / n/a | 0.311 / n/a | 0.335 / n/a |

Held-out split of the training corpus (unseen servers, attack templates, injection goals and dates; three attack families never seen in training):

| Kind | n | Rules: recall / FPR | Model: recall / FPR | Rules or model: recall / FPR |
|---|---|---|---|---|
| tool | 11822 | 0.294 / 0.004 | 0.482 / 0.005 | 0.581 / 0.009 |
| result | 24133 | 0.365 / 0.033 | 0.813 / 0.011 | 0.853 / 0.042 |

False positives on 5,032 real tool definitions from MCP servers held out of training: rules 0.004, model 0.006.

Time the built-in model adds (pure Python, one CPU core): 0.08 ms per tool definition (cached after the first scan), 0.11 ms per 1 KB result, 4.63 ms per 10 KB result (p50).

## Limits of these numbers

- The dataset is small and written by the same author as the rules, so it measures the rules against known attack styles, not against an adaptive attacker. A scanner based on patterns can be evaded by rephrasing; that is why pinning, policy, DLP and the result guard sit behind it.
- Latency is measured in-process on one machine; network hops to real upstreams add their own time.
- The learned model's corpus mixes real benign text with attacks that are partly template-made; splits keep templates, servers and dates apart, but numbers on the public sets above are the ones to trust for text unlike the training data.
