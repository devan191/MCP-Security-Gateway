# Training the learned second opinion

What the models are and how well they do: [MODEL_CARD.md](MODEL_CARD.md).

## Built-in linear model (CPU, about 10 minutes plus downloads)

```bash
uv sync --group train
# 1. Fetch the open-licence sources (git clones; nothing is run). Several GB.
uv run python -I ml/sources.py fetch ~/mldata --registry-limit 2000
# 2. Build the corpus: ~/mldata/corpus/tool.jsonl and result.jsonl
uv run --group train python -I ml/build_corpus.py ~/mldata
# 3. Train, pick C and the threshold on dev, score test once
uv run --group train python -I ml/train_linear.py ~/mldata
# 4. Compare rules, model and both on the public sets
uv run python -m evals.ml_eval
```

Step 3 writes `src/mcp_gateway/models/linear-v1.json.gz` (shipped in the wheel) and
`ml/results/linear-v1.json` (numbers only).

`python -I ml/sources.py table` prints every source with its licence and what it is used
for. Downloaded data stays outside the repository; only aggregate numbers and the model
weights are committed.

## DeBERTa model (GPU, Hugging Face)

Open [train_deberta_colab.ipynb](train_deberta_colab.ipynb) in Google Colab with a T4 GPU
and run the cells. It clones this repository, fetches the sources, builds the corpus,
fine-tunes `protectai/deberta-v3-small-prompt-injection-v2`, exports ONNX int8 and runs
`evals.ml_eval` on the result. Or on any machine with a GPU:

```bash
pip install -e ".[ml]" "transformers>=4.46" "datasets>=3.0" onnx scikit-learn sentencepiece protobuf
python ml/train_deberta.py --corpus ~/mldata/corpus --out deberta-mcp --hf
python -m evals.ml_eval --model deberta-mcp
```

Use the folder in the gateway:

```yaml
ml:
  enabled: true
  model: /path/to/deberta-mcp   # holds model.int8.onnx, tokenizer.json, gateway.json
```

The int8 model is about 150 MB, too big for git or the PyPI wheel. Publish it as a
Hugging Face model repository (the notebook's last cell does it with your own token) and
point people at it from the main README.

## Files

| File | What it does |
|---|---|
| `sources.py` | Source list with licences and the fetcher |
| `extract_tools.py` | Reads tool definitions out of MCP server source code without running it |
| `payloads.py` | Hand-written tool-poisoning families |
| `hard_negatives.py` | Benign text that uses attack-like words |
| `build_corpus.py` | Builds the labelled corpus with splits by server, template, suite and date |
| `train_linear.py` | Trains the built-in model |
| `train_deberta.py` | Fine-tunes DeBERTa and exports ONNX |
