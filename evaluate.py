"""Evaluate the rule-based checker (bec_check.py) on the dataset in dataset/.

An email counts as flagged (predicted BEC) when the decision is REVIEW or
QUARANTINE; ALLOW counts as predicted legitimate.

Prints a confusion matrix and precision / recall / F1 / false positive rate,
overall and per language, lists every mistake, and saves:
  results.csv  - one row per email with score, decision and reasons
  results.png  - bar chart of the metrics

Run:  python evaluate.py
"""

from __future__ import annotations

import csv
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")  # draw straight to a file, no window needed
import matplotlib.pyplot as plt  # noqa: E402

from bec_check import check_file  # noqa: E402

BASE = Path(__file__).resolve().parent
DATASET = BASE / "dataset"
GROUPS = [("all", "Overall"), ("ru", "Russian"), ("kk", "Kazakh"), ("en", "English")]
FLAGGED = {"REVIEW", "QUARANTINE"}
DECISIONS = ["ALLOW", "REVIEW", "QUARANTINE"]


def run_checker() -> list[dict]:
    rows = []
    with open(DATASET / "labels.csv", newline="", encoding="utf-8") as f:
        for item in csv.DictReader(f):
            result = check_file(DATASET / item["file"])
            predicted = "bec" if result["decision"] in FLAGGED else "legit"
            rows.append({
                "file": item["file"],
                "language": item["language"],
                "label": item["label"],
                "score": result["score"],
                "decision": result["decision"],
                "predicted": predicted,
                "correct": "yes" if predicted == item["label"] else "no",
                "reasons": "; ".join(f"+{r['points']} {r['reason']}" for r in result["reasons"]),
            })
    return rows


def compute_metrics(rows: list[dict]) -> dict:
    tp = sum(r["label"] == "bec" and r["predicted"] == "bec" for r in rows)
    fp = sum(r["label"] == "legit" and r["predicted"] == "bec" for r in rows)
    fn = sum(r["label"] == "bec" and r["predicted"] == "legit" for r in rows)
    tn = sum(r["label"] == "legit" and r["predicted"] == "legit" for r in rows)

    def ratio(a: float, b: float) -> float:
        return a / b if b else 0.0

    precision = ratio(tp, tp + fp)
    recall = ratio(tp, tp + fn)
    return {
        "n": len(rows), "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": precision,
        "recall": recall,
        "f1": ratio(2 * precision * recall, precision + recall),
        "fpr": ratio(fp, fp + tn),
    }


def print_metrics(title: str, m: dict) -> None:
    print(f"\n=== {title} (n={m['n']}) ===")
    print("                  predicted BEC   predicted legit")
    print(f"  actual BEC      {m['tp']:>13}   {m['fn']:>15}")
    print(f"  actual legit    {m['fp']:>13}   {m['tn']:>15}")
    print(f"  Precision {m['precision']:.2f} | Recall {m['recall']:.2f} | "
          f"F1 {m['f1']:.2f} | False positive rate {m['fpr']:.2f}")


def print_decisions(rows: list[dict]) -> None:
    print("\nDecisions by true label:")
    print(f"  {'':<12}" + "".join(f"{d:>12}" for d in DECISIONS))
    for label in ("bec", "legit"):
        subset = [r for r in rows if r["label"] == label]
        counts = "".join(f"{sum(r['decision'] == d for r in subset):>12}" for d in DECISIONS)
        print(f"  {label + f' ({len(subset)})':<12}{counts}")


def print_mistakes(rows: list[dict]) -> None:
    missed = [r for r in rows if r["label"] == "bec" and r["predicted"] == "legit"]
    false_alarms = [r for r in rows if r["label"] == "legit" and r["predicted"] == "bec"]
    for title, items in (("Missed BEC emails (false negatives)", missed),
                         ("False alarms on legitimate emails (false positives)", false_alarms)):
        print(f"\n{title}: {len(items)}")
        for r in items:
            print(f"  - {r['file']}: score {r['score']} -> {r['decision']}")
            print(f"      reasons: {r['reasons'] or 'none'}")


def save_csv(rows: list[dict]) -> None:
    # utf-8-sig so that Excel on Windows shows Cyrillic text correctly
    with open(BASE / "results.csv", "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)


def save_chart(metrics: dict[str, dict]) -> None:
    series = [
        ("precision", "Precision", "#2563eb"),
        ("recall", "Recall", "#16a34a"),
        ("f1", "F1", "#7c3aed"),
        ("fpr", "False positive rate (lower is better)", "#dc2626"),
    ]
    width = 0.2
    fig, ax = plt.subplots(figsize=(9, 5.2))
    for i, (key, label, color) in enumerate(series):
        values = [metrics[group][key] for group, _ in GROUPS]
        positions = [g + (i - 1.5) * width for g in range(len(GROUPS))]
        bars = ax.bar(positions, values, width, label=label, color=color)
        ax.bar_label(bars, labels=[f"{v:.2f}" for v in values], fontsize=8, padding=2)
    ax.set_xticks(range(len(GROUPS)),
                  [f"{title}\n(n={metrics[group]['n']})" for group, title in GROUPS])
    ax.set_ylim(0, 1.12)
    ax.set_ylabel("Value")
    ax.set_title(f"Rule-based BEC checker on {metrics['all']['n']} synthetic emails\n"
                 "(flagged = REVIEW or QUARANTINE)")
    ax.yaxis.grid(True, color="#e5e7eb")
    ax.set_axisbelow(True)
    ax.spines[["top", "right"]].set_visible(False)
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.14), ncol=2, frameon=False)
    fig.tight_layout()
    fig.savefig(BASE / "results.png", dpi=150)
    plt.close(fig)


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    rows = run_checker()
    metrics = {}
    for group, title in GROUPS:
        subset = rows if group == "all" else [r for r in rows if r["language"] == group]
        metrics[group] = compute_metrics(subset)
        print_metrics(title, metrics[group])
    print_decisions(rows)
    print_mistakes(rows)
    save_csv(rows)
    save_chart(metrics)
    print("\nSaved results.csv and results.png")


if __name__ == "__main__":
    main()
