import argparse
import csv
from collections import Counter
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent
DEFAULT_DATASET = PROJECT_ROOT / "data" / "raw" / "phishing_email.csv"


def main():
    parser = argparse.ArgumentParser(
        description="Print aggregate metadata for a phishing email CSV."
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

    counts = Counter()
    blank_counts = Counter()
    total = 0

    with dataset_path.open("r", encoding="utf-8-sig", errors="replace", newline="") as file:
        reader = csv.DictReader(file)
        required = {"text_combined", "label"}
        missing = required.difference(reader.fieldnames or [])
        if missing:
            parser.error(
                "dataset is missing required columns: "
                + ", ".join(sorted(missing))
            )

        for row in reader:
            total += 1
            counts[(row.get("label") or "").strip()] += 1
            for column in required:
                if not (row.get(column) or "").strip():
                    blank_counts[column] += 1

    print(f"Dataset: {dataset_path}")
    print(f"Rows: {total}")
    print("Label counts:")
    for label, count in sorted(counts.items()):
        print(f"  {label or '(blank)'}: {count}")
    print("Blank required fields:")
    for column in sorted(required):
        print(f"  {column}: {blank_counts[column]}")


if __name__ == "__main__":
    main()