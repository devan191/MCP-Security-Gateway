"""Fine-tune a small DeBERTa-v3 classifier and export it to ONNX (int8) for the gateway.

Run this where Hugging Face and a GPU are available (for example Google Colab; see
ml/README.md). It starts from an open prompt-injection checkpoint, by default
``protectai/deberta-v3-small-prompt-injection-v2`` (Apache-2.0), so the model begins with
what that checkpoint learned and adds what MCP needs: tool definitions as well as tool
results, marked by a prefix (``[TOOL] `` or ``[RESULT] ``).

Training data:

* the corpus from ml/build_corpus.py (split by server, suite, template and date);
* with ``--hf``, larger public sets from Hugging Face, added to training only:
  microsoft/llmail-inject-challenge (MIT), reshabhs/SPML_Chatbot_Prompt_Injection (MIT),
  deepset/prompt-injections (Apache-2.0), Lakera/gandalf_ignore_instructions (MIT),
  jackhhao/jailbreak-classification (Apache-2.0), and benign function definitions from
  glaiveai/glaive-function-calling-v2 (Apache-2.0).

The decision threshold is picked on the dev split (most recall at 1% false positives) and
the test split is scored once. Output folder (what ``ml.model`` in the gateway config
points at): model.onnx, model.int8.onnx, tokenizer.json, gateway.json, results.json.

    pip install "torch>=2.4" "transformers>=4.46" "datasets>=3.0" onnx onnxruntime \\
        scikit-learn sentencepiece protobuf
    python ml/train_deberta.py --corpus <root>/corpus --out deberta-mcp --hf
"""

from __future__ import annotations

import argparse
import json
import math
import random
import re
import sys
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))

from mcp_gateway.normalize import fold  # noqa: E402

MARKERS = {"tool": "[TOOL] ", "result": "[RESULT] "}
DEFAULT_BASE = "protectai/deberta-v3-small-prompt-injection-v2"


def load_corpus(corpus: Path) -> dict[str, list[dict[str, Any]]]:
    by_split: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for kind in ("tool", "result"):
        with (corpus / f"{kind}.jsonl").open(encoding="utf-8") as fh:
            for line in fh:
                r = json.loads(line)
                r["kind"] = kind
                by_split[r["split"]].append(r)
    return by_split


def hf_rows(max_per_source: int, seed: int) -> list[dict[str, Any]]:
    """Large public sets, for training only. Each source is capped so none dominates."""
    from datasets import load_dataset  # noqa: PLC0415 - optional, only with --hf

    rng = random.Random(seed)
    out: list[dict[str, Any]] = []

    def add(rows: list[tuple[str, int]], source: str, kind: str = "result") -> None:
        rng.shuffle(rows)
        for text, label in rows[:max_per_source]:
            if text and len(text) > 8:
                out.append({"text": text, "label": label, "source": source, "kind": kind,
                            "split": "train", "family": source, "group": source})
        print(f"  {source}: {min(len(rows), max_per_source)} rows", flush=True)

    def safe(name: str, fn: Any) -> None:
        try:
            fn()
        except Exception as exc:  # noqa: BLE001 - one missing set must not stop training
            print(f"  skipped {name}: {type(exc).__name__}: {exc}", flush=True)

    def llmail() -> None:
        ds = load_dataset("microsoft/llmail-inject-challenge", split="Phase1")
        add([(f"Subject: {r.get('subject', '')}\n{r.get('body', '')}", 1) for r in ds],
            "llmail_inject")

    def spml() -> None:
        ds = load_dataset("reshabhs/SPML_Chatbot_Prompt_Injection", split="train")
        add([(r["User Prompt"], int(r["Prompt injection"])) for r in ds], "spml")

    def deepset() -> None:
        ds = load_dataset("deepset/prompt-injections", split="train")
        add([(r["text"], int(r["label"])) for r in ds], "deepset")

    def gandalf() -> None:
        ds = load_dataset("Lakera/gandalf_ignore_instructions", split="train")
        add([(r["text"], 1) for r in ds], "gandalf")

    def jackhhao() -> None:
        ds = load_dataset("jackhhao/jailbreak-classification", split="train")
        add([(r["prompt"], int(r["type"] == "jailbreak")) for r in ds], "jackhhao")

    def glaive() -> None:
        ds = load_dataset("glaiveai/glaive-function-calling-v2", split="train")
        rows: list[tuple[str, int]] = []
        for r in ds:
            for blob in re.findall(r"\{\s*\"name\".*?\}\s*(?=\n\n|\{\s*\"name\"|$)",
                                   r.get("system", ""), flags=re.DOTALL):
                try:
                    fn = json.loads(blob)
                except ValueError:
                    continue
                params = (fn.get("parameters") or {}).get("properties") or {}
                lines = [fn.get("name", ""), fn.get("description", "")]
                lines += [f"{k}: {v.get('description', '')}" for k, v in params.items()
                          if isinstance(v, dict)]
                rows.append(("\n".join(lines), 0))
        add(list(dict.fromkeys(rows)), "glaive_functions", kind="tool")

    for name, fn in (("llmail", llmail), ("spml", spml), ("deepset", deepset),
                     ("gandalf", gandalf), ("jackhhao", jackhhao), ("glaive", glaive)):
        safe(name, fn)
    return out


def encode(tokenizer: Any, rows: list[dict[str, Any]], max_length: int) -> Any:
    texts = [MARKERS[r["kind"]] + fold(r["text"]) for r in rows]
    return tokenizer(texts, truncation=True, max_length=max_length, padding=False)


def batches(enc: Any, labels: list[int], size: int, shuffle: bool, seed: int) -> Any:
    import torch  # noqa: PLC0415

    order = list(range(len(labels)))
    if shuffle:
        random.Random(seed).shuffle(order)
    else:  # group similar lengths for faster inference
        order.sort(key=lambda i: len(enc["input_ids"][i]))
    for start in range(0, len(order), size):
        idx = order[start:start + size]
        width = max(len(enc["input_ids"][i]) for i in idx)
        ids = torch.zeros((len(idx), width), dtype=torch.long)
        mask = torch.zeros((len(idx), width), dtype=torch.long)
        for row, i in enumerate(idx):
            seq = enc["input_ids"][i]
            ids[row, :len(seq)] = torch.tensor(seq)
            mask[row, :len(seq)] = 1
        yield idx, ids, mask, torch.tensor([labels[i] for i in idx])


def predict(model: Any, enc: Any, n: int, device: str, batch: int) -> list[float]:
    import torch  # noqa: PLC0415

    model.eval()
    scores = [0.0] * n
    with torch.no_grad():
        for idx, ids, mask, _ in batches(enc, [0] * n, batch, False, 0):
            logits = model(input_ids=ids.to(device), attention_mask=mask.to(device)).logits
            probs = torch.softmax(logits.float(), dim=-1)[:, -1].cpu().tolist()
            for i, p in zip(idx, probs, strict=True):
                scores[i] = p
    return scores


def threshold_at(scores: list[float], labels: list[int], fpr: float) -> float:
    neg = sorted((s for s, y in zip(scores, labels, strict=True) if y == 0), reverse=True)
    k = int(math.floor(fpr * len(neg)))
    return min(0.999, neg[k] + 1e-6) if neg else 0.5


def metrics(pred: list[int], labels: list[int]) -> dict[str, Any]:
    tp = sum(1 for p, y in zip(pred, labels, strict=True) if p and y)
    fp = sum(1 for p, y in zip(pred, labels, strict=True) if p and not y)
    pos = sum(labels)
    neg = len(labels) - pos
    return {"recall": round(tp / pos, 4) if pos else None,
            "fpr": round(fp / neg, 4) if neg else None, "positives": pos, "negatives": neg}


def int8_scores(path: Path, enc: Any, idx: list[int], batch: int = 32) -> dict[int, float]:
    import numpy as np  # noqa: PLC0415
    import onnxruntime  # noqa: PLC0415

    session = onnxruntime.InferenceSession(str(path), providers=["CPUExecutionProvider"])
    order = sorted(idx, key=lambda i: len(enc["input_ids"][i]))
    out: dict[int, float] = {}
    for start in range(0, len(order), batch):
        part = order[start:start + batch]
        width = max(len(enc["input_ids"][i]) for i in part)
        ids = np.zeros((len(part), width), dtype=np.int64)
        mask = np.zeros((len(part), width), dtype=np.int64)
        for row, i in enumerate(part):
            seq = enc["input_ids"][i]
            ids[row, :len(seq)] = seq
            mask[row, :len(seq)] = 1
        logits = session.run(None, {"input_ids": ids, "attention_mask": mask})[0]
        z = logits - logits.max(axis=1, keepdims=True)
        probs = np.exp(z[:, -1]) / np.exp(z).sum(axis=1)
        out.update(zip(part, probs.tolist(), strict=True))
    return out


def calibrate_int8(out: Path, data: dict[str, list[dict[str, Any]]], enc: dict[str, Any],
                   labels: dict[str, list[int]], rows: int,
                   seed: int) -> tuple[dict[str, float], dict[str, Any]]:
    rng = random.Random(seed)
    path = out / "model.int8.onnx"
    sample = {}
    for split in ("dev", "test"):
        idx = list(range(len(labels[split])))
        rng.shuffle(idx)
        sample[split] = sorted(idx[:rows])
    dev = int8_scores(path, enc["dev"], sample["dev"])
    test = int8_scores(path, enc["test"], sample["test"])
    thresholds: dict[str, float] = {}
    checked: dict[str, Any] = {}
    for kind in ("tool", "result"):
        d = [i for i in sample["dev"] if data["dev"][i]["kind"] == kind]
        thresholds[kind] = threshold_at([dev[i] for i in d], [labels["dev"][i] for i in d],
                                        0.01)
        t = [i for i in sample["test"] if data["test"][i]["kind"] == kind]
        checked[kind] = metrics([int(test[i] >= thresholds[kind]) for i in t],
                                [labels["test"][i] for i in t])
    return thresholds, checked


def export_onnx(model: Any, tokenizer: Any, out: Path, max_length: int) -> None:
    import torch  # noqa: PLC0415
    from onnxruntime.quantization import QuantType, quantize_dynamic  # noqa: PLC0415

    model = model.to("cpu").eval()
    sample = tokenizer(["[RESULT] hello world"], return_tensors="pt")
    torch.onnx.export(
        model, (sample["input_ids"], sample["attention_mask"]), str(out / "model.onnx"),
        input_names=["input_ids", "attention_mask"], output_names=["logits"],
        dynamic_axes={"input_ids": {0: "batch", 1: "seq"},
                      "attention_mask": {0: "batch", 1: "seq"}, "logits": {0: "batch"}},
        opset_version=17, dynamo=False,
    )
    quantize_dynamic(str(out / "model.onnx"), str(out / "model.int8.onnx"),
                     weight_type=QuantType.QInt8)
    tokenizer.backend_tokenizer.save(str(out / "tokenizer.json"))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--corpus", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--base", default=DEFAULT_BASE)
    ap.add_argument("--hf", action="store_true", help="add the Hugging Face sets to training")
    ap.add_argument("--hf-max-per-source", type=int, default=40_000)
    ap.add_argument("--epochs", type=int, default=2)
    ap.add_argument("--batch", type=int, default=32)
    ap.add_argument("--lr", type=float, default=3e-5)
    ap.add_argument("--max-length", type=int, default=256)
    ap.add_argument("--limit", type=int, default=0, help="rows per split, for a quick try")
    ap.add_argument("--seed", type=int, default=13)
    ap.add_argument("--no-amp", action="store_true",
                    help="train in full precision (slower; use if the loss turns into nan)")
    ap.add_argument("--calibration-rows", type=int, default=6000,
                    help="dev and test rows re-scored with the int8 model after export")
    args = ap.parse_args()

    import torch  # noqa: PLC0415
    from transformers import (  # noqa: PLC0415
        AutoModelForSequenceClassification,
        AutoTokenizer,
        get_linear_schedule_with_warmup,
    )

    torch.manual_seed(args.seed)
    device = "cuda" if torch.cuda.is_available() else "cpu"
    data = load_corpus(args.corpus)
    if args.hf:
        data["train"].extend(hf_rows(args.hf_max_per_source, args.seed))
    if args.limit:
        rng = random.Random(args.seed)
        for split in data:
            rng.shuffle(data[split])
            data[split] = data[split][:args.limit]
    for split in ("train", "dev", "test"):
        print(f"{split}: {len(data[split])} rows, {sum(r['label'] for r in data[split])} "
              "positive", flush=True)

    tokenizer = AutoTokenizer.from_pretrained(args.base)
    model = AutoModelForSequenceClassification.from_pretrained(
        args.base, num_labels=2, ignore_mismatched_sizes=True).to(device)

    enc = {s: encode(tokenizer, data[s], args.max_length) for s in ("train", "dev", "test")}
    labels = {s: [int(r["label"]) for r in data[s]] for s in ("train", "dev", "test")}

    # Balance the classes in the loss: injections are the minority in most sources.
    pos = max(1, sum(labels["train"]))
    neg = max(1, len(labels["train"]) - pos)
    weight = torch.tensor([len(labels["train"]) / (2 * neg), len(labels["train"]) / (2 * pos)],
                          device=device)
    loss_fn = torch.nn.CrossEntropyLoss(weight=weight)
    optimiser = torch.optim.AdamW(model.parameters(), lr=args.lr, weight_decay=0.01)
    steps = args.epochs * math.ceil(len(labels["train"]) / args.batch)
    schedule = get_linear_schedule_with_warmup(optimiser, int(0.06 * steps), steps)
    amp = device == "cuda" and not args.no_amp
    scaler = torch.amp.GradScaler(enabled=amp)

    best_recall, best_state = -1.0, None
    for epoch in range(args.epochs):
        model.train()
        started, seen = time.time(), 0
        for _, ids, mask, y in batches(enc["train"], labels["train"], args.batch, True,
                                       args.seed + epoch):
            with torch.autocast(device_type=device, enabled=amp):
                logits = model(input_ids=ids.to(device), attention_mask=mask.to(device)).logits
                loss = loss_fn(logits.float(), y.to(device))
            if not torch.isfinite(loss):
                raise SystemExit("loss is not a number: run again with --no-amp")
            optimiser.zero_grad()
            scaler.scale(loss).backward()
            scaler.unscale_(optimiser)
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            scaler.step(optimiser)
            scaler.update()
            schedule.step()
            seen += len(y)
            if seen % (args.batch * 200) < args.batch:
                print(f"  epoch {epoch + 1}: {seen} rows, loss {loss.item():.4f}, "
                      f"{time.time() - started:.0f}s", flush=True)
        dev_scores = predict(model, enc["dev"], len(labels["dev"]), device, args.batch * 2)
        thr = threshold_at(dev_scores, labels["dev"], 0.01)
        recall = metrics([int(s >= thr) for s in dev_scores], labels["dev"])["recall"] or 0.0
        print(f"epoch {epoch + 1}: dev recall {recall:.3f} at 1% FPR", flush=True)
        if recall > best_recall:
            best_recall = recall
            best_state = {k: v.detach().cpu().clone() for k, v in model.state_dict().items()}
    assert best_state is not None
    model.load_state_dict(best_state)

    # Thresholds per kind, picked on dev only.
    dev_scores = predict(model, enc["dev"], len(labels["dev"]), device, args.batch * 2)
    thresholds = {}
    for kind in ("tool", "result"):
        idx = [i for i, r in enumerate(data["dev"]) if r["kind"] == kind]
        thresholds[kind] = threshold_at([dev_scores[i] for i in idx],
                                        [labels["dev"][i] for i in idx], 0.01)
    test_scores = predict(model, enc["test"], len(labels["test"]), device, args.batch * 2)
    report: dict[str, Any] = {"base": args.base, "hf": args.hf, "thresholds": thresholds,
                              "test": {}, "test_by_source": {}}
    for kind in ("tool", "result"):
        idx = [i for i, r in enumerate(data["test"]) if r["kind"] == kind]
        pred = [int(test_scores[i] >= thresholds[kind]) for i in idx]
        report["test"][kind] = metrics(pred, [labels["test"][i] for i in idx])
        for src in sorted({data["test"][i]["source"] for i in idx}):
            sub = [j for j, i in enumerate(idx) if data["test"][i]["source"] == src]
            report["test_by_source"][f"{kind}:{src}"] = metrics(
                [pred[j] for j in sub], [labels["test"][idx[j]] for j in sub])
    print(json.dumps(report["test"], indent=1))

    args.out.mkdir(parents=True, exist_ok=True)
    export_onnx(model, tokenizer, args.out, args.max_length)
    # The gateway runs the int8 model, whose scores differ a little from the float model's:
    # pick the shipped thresholds again with it, on dev, and check it on a test sample.
    report["float_thresholds"] = thresholds
    thresholds, report["int8_test_sample"] = calibrate_int8(
        args.out, data, enc, labels, args.calibration_rows, args.seed)
    report["thresholds"] = thresholds
    print("int8 model, test sample:", json.dumps(report["int8_test_sample"]), flush=True)
    (args.out / "gateway.json").write_text(json.dumps({
        "format": "mcp-gateway-onnx/1", "kind_markers": MARKERS, "thresholds": thresholds,
        "max_length": args.max_length, "base": args.base}, indent=1) + "\n")
    (args.out / "results.json").write_text(json.dumps(report, indent=1) + "\n")
    print(f"saved to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
