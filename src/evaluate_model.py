import argparse
import csv
from pathlib import Path

from analyzer import analyze_email


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DATASET = Path(__file__).resolve().with_name("phishing_dataset.csv")


def main():
    parser = argparse.ArgumentParser(
        description="Evaluate the detector against the bundled demo CSV."
    )
    parser.add_argument(
        "--dataset",
        type=Path,
        default=DEFAULT_DATASET,
        help="CSV with email, sender, and expected columns (default: %(default)s)",
    )
    args = parser.parse_args()
    dataset_path = args.dataset
    if not dataset_path.is_absolute():
        dataset_path = PROJECT_ROOT / dataset_path
    if not dataset_path.is_file():
        parser.error(f"dataset file not found: {dataset_path}")

    tp = tn = fp = fn = total = 0
    with dataset_path.open("r", encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)
        required = {"email", "sender", "expected"}
        missing = required.difference(reader.fieldnames or [])
        if missing:
            parser.error(
                "dataset is missing required columns: "
                + ", ".join(sorted(missing))
            )

        for row in reader:
            result = analyze_email(
                row["email"],
                row["sender"],
            )
            expected = row["expected"].strip().upper()
            actual = result["classification"]
            expected_phishing = expected == "PHISHING"
            actual_phishing = actual == "PHISHING"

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

    print("PHISHING DETECTOR DEMO EVALUATION")
    print("=" * 50)
    print("Total emails    :", total)
    print("True positives  :", tp)
    print("True negatives  :", tn)
    print("False positives :", fp)
    print("False negatives :", fn)
    print("-" * 50)
    print(f"Accuracy  : {accuracy * 100:.2f}%")
    print(f"Precision : {precision * 100:.2f}%")
    print(f"Recall    : {recall * 100:.2f}%")
    print(f"F1-score  : {f1 * 100:.2f}%")


if __name__ == "__main__":
    main()