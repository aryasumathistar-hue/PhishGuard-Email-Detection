# PhishGuard

PhishGuard is a local educational prototype that analyzes email text, sender
address, optional email headers, and URLs. It combines a TF-IDF/logistic
regression model with indicator-based checks and reports a risk score from
0 to 100, classified as **SAFE**, **SUSPICIOUS**, or **PHISHING**.

This is a triage and awareness tool, not a replacement for a secure email
gateway or a guarantee that an email is safe.

## Features

- CustomTkinter desktop interface and interactive command-line interface.
- Text classification using a locally supplied or trained model artifact,
  plus sender, URL, header, keyword, and content-pattern checks.
- Explanations of detected indicators and a combined risk score.
- Scripts for inspecting, training, and evaluating a model.

**Model and dataset files are not included in this repository.** The app and
tests load `src/phishing_model.joblib` at import time. Create that file from an
authorized dataset or obtain a model you are authorized to use before running
the app, tests, or evaluation scripts. The full dataset and 50-row demo CSV
are also not included.

The analysis API is `analyze_email(email_text, sender_email="", headers=None)`.
The second positional argument is the sender address.

## Requirements and setup (Windows)

The project was exercised with Python 3.15.3. The direct third-party
dependencies are pinned in `requirements.txt`; Tkinter is part of the Python
installation.

From the project directory in PowerShell:

```powershell
py -3.15 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

## Prepare a local model

Obtain a dataset you are authorized to use. It must have `text_combined` and
`label` columns, where labels are `0` (non-phishing) or `1` (phishing). Train
the model locally before running the application or tests:

```powershell
python .\src\train_model.py --dataset "C:\path\to\phishing_email.csv"
```

By default, this writes `src\phishing_model.joblib`. You can provide
`--model-output` to write the artifact elsewhere, but the application expects
the model at `src\phishing_model.joblib`. This model is a local artifact and
is ignored by Git; do not commit or redistribute it unless you have verified
its provenance and redistribution rights.

Then launch the desktop app or CLI:

```powershell
python .\src\gui.py
python .\src\main.py
```

Run the tests after preparing `src\phishing_model.joblib`:

```powershell
python -m unittest discover -s src -p "test_*.py"
```

`src\evaluate_model.py` requires a local `src\phishing_dataset.csv` demo file
with `email`, `sender`, and `expected` columns. That file is not included.
`src\external_evaluation.py` requires an authorized external dataset. Both
scripts require a local model and report aggregate metrics only. No evaluation
metrics are claimed as reproducible from this source-only repository.

## Data tools

The full external training dataset and bundled demo dataset are not included.
Keep an authorized dataset outside the project or under the ignored
`data/raw/` directory. The training and external-evaluation dataset must have
`text_combined` and `label` columns; labels must be `0` (non-phishing) or `1`
(phishing).

Pass its path explicitly to the tools:

```powershell
python .\inspect_dataset.py --dataset "C:\path\to\phishing_email.csv"
python .\src\train_model.py --dataset "C:\path\to\phishing_email.csv"
python .\src\external_evaluation.py --dataset "C:\path\to\phishing_email.csv"
```

`inspect_dataset.py` prints aggregate label and missing-value counts only; it
does not print example email content. Evaluation tools report aggregate
metrics and do not print missed email bodies or sender addresses. Training
writes the model to `src\phishing_model.joblib` by default; use
`--model-output` to choose another location.

`src\phishing_dataset.csv` is intentionally not tracked or distributed.
If you separately obtain authorized demo data with `email`, `sender`, and
`expected` columns, place it there for `evaluate_model.py`.

## Risk scoring

The implementation combines the model's phishing probability (70%) and the
rule-based score (30%). The resulting score is clamped to 0–100 and mapped as
follows:

| Risk score | Classification |
|---|---|
| 0–34 | SAFE |
| 35–64 | SUSPICIOUS |
| 65–100 | PHISHING |

The combined score is a heuristic, not a calibrated real-world probability.
The model probability is included separately in the analysis result.

## Project layout

```text
PhishGuard-Email-Detection/
├── .gitignore
├── README.md
├── requirements.txt
├── inspect_dataset.py
├── PhishGuard_Final_Project_Report.pdf
├── evidence/
│   └── suspicious_test.png
└── src/
    ├── analyzer.py
    ├── detector.py
    ├── evaluate_model.py
    ├── external_evaluation.py
    ├── gui.py
    ├── main.py
    ├── test_detector.py
    └── train_model.py
```

The trained model and both datasets are intentionally absent from the
published file list. A newly cloned copy cannot run the app, tests, or
evaluation scripts until you obtain an authorized dataset and train the
required model artifact locally. The README setup steps describe this process.

The screenshot in `evidence/` shows an earlier interface and is not a current
UI result; refresh it before using it as evidence of the current application.

## Privacy, provenance, and limitations

The GUI and CLI analyze input in-process and do not send or save it themselves.
The dataset tools read local files; do not use personal or confidential email
data unless you have authorization, and do not commit raw email datasets.
The ignored `data/raw/` path helps prevent accidental inclusion, but is not a
substitute for checking files before sharing the project.

The serialized model is a Python `joblib` artifact. Only load model files from
a source you trust. The provenance and redistribution terms for the existing
model, demo dataset, and report have not been verified. No project license
file is present; confirm ownership and permissions before redistributing them.

The tool does not check live URL reputation or verify SPF, DKIM, or DMARC.
Sender-format checks do not authenticate the sender. False positives and false
negatives are possible, and a SAFE result is not proof that an email is safe.
