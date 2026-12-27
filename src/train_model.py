import argparse
from pathlib import Path

import joblib
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DATASET = PROJECT_ROOT / "data" / "raw" / "phishing_email.csv"
DEFAULT_MODEL = PROJECT_ROOT / "src" / "phishing_model.joblib"


def main():
    parser = argparse.ArgumentParser(description="Train the PhishGuard text model.")
    parser.add_argument(
        "--dataset",
        type=Path,
        default=DEFAULT_DATASET,
        help="CSV with text_combined and label columns (default: %(default)s)",
    )
    parser.add_argument(
        "--model-output",
        type=Path,
        default=DEFAULT_MODEL,
        help="Path for the trained joblib model (default: %(default)s)",
    )
    args = parser.parse_args()
    dataset_path = args.dataset
    if not dataset_path.is_absolute():
        dataset_path = PROJECT_ROOT / dataset_path
    if not dataset_path.is_file():
        parser.error(f"dataset file not found: {dataset_path}")

    df = pd.read_csv(dataset_path)
    required = {"text_combined", "label"}
    missing = required.difference(df.columns)
    if missing:
        parser.error(
            "dataset is missing required columns: " + ", ".join(sorted(missing))
        )

    df = df[["text_combined", "label"]].dropna().copy()
    df["text_combined"] = df["text_combined"].astype(str)
    df["label"] = pd.to_numeric(df["label"], errors="coerce")
    df = df.dropna(subset=["label"])
    df["label"] = df["label"].astype(int)
    df = df[df["label"].isin([0, 1])]
    if df.empty or set(df["label"]) != {0, 1}:
        parser.error("dataset must contain non-empty examples for labels 0 and 1")

    X = df["text_combined"]
    y = df["label"]
    print("Total emails:", len(df))
    print("Label distribution:")
    print(y.value_counts().sort_index().to_string())

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.20,
        random_state=42,
        stratify=y,
    )

    model = Pipeline(
        [
            (
                "tfidf",
                TfidfVectorizer(
                    max_features=100000,
                    ngram_range=(1, 2),
                    min_df=2,
                    sublinear_tf=True,
                    strip_accents="unicode",
                ),
            ),
            (
                "classifier",
                LogisticRegression(max_iter=1000, class_weight="balanced"),
            ),
        ]
    )

    print("\nTraining model...")
    model.fit(X_train, y_train)
    predictions = model.predict(X_test)

    print("\nMODEL EVALUATION")
    print("=" * 50)
    print(f"Accuracy: {accuracy_score(y_test, predictions) * 100:.2f}%")
    print("\nClassification Report:")
    print(classification_report(y_test, predictions, zero_division=0))
    print("\nConfusion Matrix:")
    print(confusion_matrix(y_test, predictions))

    model_path = args.model_output
    if not model_path.is_absolute():
        model_path = PROJECT_ROOT / model_path
    model_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, model_path)
    print(f"\nModel saved to: {model_path}")


if __name__ == "__main__":
    main()