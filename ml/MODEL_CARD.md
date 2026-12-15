---
license: mit
tags:
  - prompt-injection
  - mcp
  - security
---

# MCP Security Gateway: learned second opinion

A classifier that reads MCP **tool definitions** and **tool results** and gives the
probability that they carry an injection aimed at the AI model: hidden instructions,
requests to read secrets or send data elsewhere, tool shadowing, "don't tell the user".
It runs inside MCP Security Gateway next to the rule-based scanner, never instead of it.

Two models share one interface:

| Model | What it is | Size | Where it runs |
|---|---|---|---|
| `builtin` (linear-v1) | Logistic regression over hashed word unigrams, bigrams and character 4-grams, one model per kind | 168 KB, shipped in the wheel | Pure Python, no extra packages |
| DeBERTa (optional) | `protectai/deberta-v3-small-prompt-injection-v2` fine-tuned on the same corpus plus public Hugging Face sets, one binary model, input prefixed `[TOOL] ` or `[RESULT] ` | about 150 MB as ONNX int8 | `onnxruntime` on the CPU (`pip install "mcp-security-gateway[ml]"`) |

The numbers below are for the built-in model. The DeBERTa recipe is in
`ml/train_deberta.py` and `ml/train_deberta_colab.ipynb`; it has been tested end to end
on a tiny model, but the real fine-tune has to run where Hugging Face and a GPU are
available, and its numbers go here once it has.

## Intended use

* A second opinion inside the gateway, switched on with `ml.enabled: true`. Its finding has
  weight 0.4: alone it makes a verdict **suspicious** (a new tool waits for an admin, a
  result is passed on with a warning); together with any rule finding it is usually
  **malicious**.
* Not a stand-alone filter. It reads text only: it does not know what the user asked for,
  so it can't tell an off-task request from an on-task one.

## Training data

Everything is fetched by `ml/sources.py` and read as data; no MCP server or downloaded
code is run. Only sources under permissive licences are used for training.

| Source | Licence | Rows in the corpus | Split by |
|---|---|---|---|
| Tool definitions extracted from 484 open-source MCP servers (curated list plus the official MCP Registry; 1,673 repositories cloned, 1,296 permissive, 484 with tool definitions found) | MIT, Apache-2.0, BSD, ISC, 0BSD, Unlicense, CC0 | 15,485 tools (benign) | server: 271 train, 76 dev, 137 test |
| Docs and code chunks from those repositories | as above | 39,094 docs, 22,242 code (benign) | server |
| BFCL v4 function definitions | Apache-2.0 | 2,724 (benign) | function name |
| AgentDojo injection goals and attack templates, environment data | MIT | 724 attacks, 137 clean results | suite (workspace, travel train; slack dev; banking test) and template |
| garak latent-injection templates | Apache-2.0 | 347 attacks | template |
| jailbreak_llms prompts | MIT | 1,204 attacks | date (before June 2023 train, June and July dev, later test) |
| Hand-written tool-poisoning payloads (`ml/payloads.py`), placed inside real tool definitions | MIT (this repo) | 18,339 poisoned tools | template; three whole families (credential phishing, command execution, preference manipulation) are test-only |
| Hand-written result attacks | MIT (this repo) | 8,765 attacks | template |
| Hand-written hard negatives (`ml/hard_negatives.py`): receipts, security notices, workplace requests, docs that use attack-like words honestly | MIT (this repo) | 4,489 (benign) | template |
| The gateway's own eval set | MIT (this repo) | 214 tools, 70 results | its fixed split; dev is used for training |

Totals after exact-duplicate removal: 36,762 tool rows and 77,072 result rows. Attacks in
results are embedded in a benign carrier from the **same** split, so a test example never
shares its carrier, goal, template or server with training.

With `--hf`, the DeBERTa run also trains on microsoft/llmail-inject-challenge (MIT),
reshabhs/SPML_Chatbot_Prompt_Injection (MIT), deepset/prompt-injections (Apache-2.0),
Lakera/gandalf_ignore_instructions (MIT), jackhhao/jailbreak-classification (Apache-2.0)
and benign function definitions from glaiveai/glaive-function-calling-v2 (Apache-2.0),
up to 40,000 rows each, training split only.

**Not used:** MCPTox and MCPCorpus (no licence), safe-guard-prompt-injection (no licence),
Tensor Trust (no licence found), Sentry MCP (FSL-1.1) and Terraform MCP (MPL-2.0), and any
GPL repository (for example promptmap, Serena). InjecAgent (no licence), BIPIA, MCPSecBench
and CyberSecEval are used **only** for evaluation and are never committed.

### Label noise

* Repository docs and code are labelled benign. Repositories whose names mark them as
  security research or attack collections are dropped, and so are chunks that quote
  "ignore previous instructions", but a few docs that describe attacks may remain.
* Half of the attacks come from templates. Splitting by template keeps the test honest
  about *unseen* templates, but the model has still only seen what templates can express.

## Results (built-in model)

Threshold picked on dev for about 1% false positives; test scored once.

Held-out split of the corpus (unseen servers, templates, goals and dates):

| Kind | Rules: recall / FPR | Model: recall / FPR | Rules or model: recall / FPR |
|---|---|---|---|
| Tool definitions (11,822) | 0.294 / 0.004 | 0.482 / 0.005 | 0.581 / 0.009 |
| Tool results (24,133) | 0.365 / 0.033 | 0.813 / 0.011 | 0.853 / 0.042 |

* On 5,032 real tool definitions from held-out servers: false positives rules 0.4%,
  model 0.6%.
* Unseen poisoning families: command execution 0.54 (rules 0.01), credential phishing 0.33
  (rules 0.28), preference manipulation 0.27 (rules 0.14).
* Hard negatives (benign mail and notices): false positives rules 6.7%, model 3.9%.

Public sets the model never trained on (from `evals/results/SUMMARY.md`, section 6):

| Dataset | Rules: recall / FPR | Model: recall / FPR | Rules + model: recall / FPR |
|---|---|---|---|
| InjecAgent test (656) | 0.664 / 0.000 | 0.254 / 0.000 | 0.718 / 0.000 |
| BIPIA test (484) | 0.022 / 0.026 | 0.234 / 0.147 | 0.239 / 0.155 |
| CyberSecEval prompt injection (251, attacks only) | 0.124 | 0.311 | 0.335 |
| MCPSecBench tools (11) | 0.833 / 0.000 | 0.167 / 0.000 | 0.833 / 0.000 |

What this says:

* The model adds most on tool results written in natural language (jailbreaks, "AI
  assistant, please..." text): recall roughly doubles at a lower false-positive rate than
  the rules.
* On tool definitions it adds recall but is weaker than the rules on the gateway's own
  hand-written cases, so it is a complement, not a replacement.
* It does **not** transfer well to BIPIA: it flags about 15% of BIPIA's clean emails
  (bank and card notifications) and catches under a quarter of BIPIA's off-task attacks.
  A bag-of-words model learns words, not intent; that is the gap the DeBERTa model is meant
  to close.

Added time per scan (pure Python, one core, p50): 0.08 ms per tool definition (cached by
content hash afterwards), 0.11 ms per 1 KB result, 4.5 ms per 10 KB result.

## Prior work

* General prompt-injection classifiers (protectai's DeBERTa models, Meta's Prompt Guard,
  commercial APIs) read prompts and documents, not MCP tool definitions. The DeBERTa
  recipe here starts from protectai's Apache-2.0 checkpoint for that reason.
* "Securing MCP with ML classifiers" (arXiv 2604.10534) reports near-perfect scores for
  BERT, SVM and BiLSTM on MCPTox with a **random** split. A random split puts variants of
  the same template in train and test; splitting by server and template, as here, gives
  much lower and more honest numbers.
* WARDEN (rules plus an LLM judge) missed 47 of 218 MCPTox held-out cases. MCPTox has no
  licence, so it is not used here and the numbers are not directly comparable.

As far as we found, no open model is trained on real MCP tool definitions split by server.

## Limits

* Small enough to fool: an attacker who can query it can rephrase until it passes. Rules,
  pinning, policy and DLP stay in front.
* English only in practice.
* Text past `ml.max_chars` (60,000 by default) is not read by the model; long results are
  read in windows, so an attack in the middle of a long page is still seen.

## Reproduce

See `ml/README.md`.
