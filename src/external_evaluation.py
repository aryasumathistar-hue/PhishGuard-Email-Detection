import argparse
import csv
import sys
from pathlib import Path

from analyzer import analyze_email


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DATASET = PROJECT_ROOT / "data" / "raw" / "phishing_email.csv"


def main():
    parser = argparse.ArgumentParser(
        description="Evaluate PhishGuard against a labeled external CSV."
    )
    parser.add_argument(
        "--dataset",
        type=Path,
        default=DEFAULT_DATASET,
        help="CSV with text_combined and label columns (default: %(default)s)",
    )
    args = parser.parse_args()
    dataset_path = args.dataset
    if not dataset_path.is_absolute():
        dataset_path = PROJECT_ROOT / dataset_path
    if not dataset_path.is_file():
        parser.error(f"dataset file not found: {dataset_path}")

    csv.field_size_limit(min(sys.maxsize, 2**31 - 1))
    tp = tn = fp = fn = total = 0
    with dataset_path.open(
        "r", encoding="utf-8-sig", errors="replace", newline=""
    ) as file:
        reader = csv.DictReader(file)
        required = {"text_combined", "label"}
        missing = required.difference(reader.fieldnames or [])
        if missing:
            parser.error(
                "dataset is missing required columns: "
                + ", ".join(sorted(missing))
            )

        for row in reader:
            email_text = (row.get("text_combined") or "").strip()
            label = (row.get("label") or "").strip()
            if not email_text or label not in ("0", "1"):
                continue

            result = analyze_email(email_text)
            expected_phishing = label == "1"
            actual_phishing = result["classification"] != "SAFE"

            if expected_phishing and actual_phishing:
                tp += 1
            elif not expected_phishing and not actual_phishing:
                tn += 1
            elif not expected_phishing and actual_phishing:
                fp += 1
            else:
                fn += 1
            total += 1

    accuracy = (tp + tn) / total if total else 0
    precision = tp / (tp + fp) if tp + fp else 0
    recall = tp / (tp + fn) if tp + fn else 0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0

    print("EXTERNAL DATASET EVALUATION")
    print("=" * 55)
    print("Total tested    :", total)
    print("True positives  :", tp)
    print("True negatives  :", tn)
    print("False positives :", fp)
    print("False negatives :", fn)
    print("-" * 55)
    print(f"Accuracy  : {accuracy * 100:.2f}%")
    print(f"Precision : {precision * 100:.2f}%")
    print(f"Recall    : {recall * 100:.2f}%")
    print(f"F1-score  : {f1 * 100:.2f}%")


if __name__ == "__main__":
    main()