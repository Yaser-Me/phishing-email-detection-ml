# Run the project

Create an isolated environment and install the declared dependencies:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

The public tests run without the raw dataset. Two source-dependent integration
tests skip when SpaPhish is absent:

```powershell
python -m unittest discover -s tests -v
```

For the source-present checks, download SpaPhish version 5 and place the four
files in the ignored `data/external/spaphish/` directory as described in the
[source record](data/DATASET_SOURCE.md). Then run:

```powershell
python phishing_validation.py
python phishing_validation.py --validation-triage
python -m unittest discover -s tests -v
jupyter nbconvert --execute --to notebook --inplace phishing_email_detection.ipynb
```

These commands regenerate only development evidence. Review the notebook and
`results/` diffs before retaining generated output.

## Frozen final evaluation

The committed 2025 result is the only official final evaluation. The normal
`--score-final-holdout` action is permanently closed and refuses before reading
data, even when given alternate paths.

A separate private reproduction action exists only for deliberate verification
of the frozen procedure. It requires the verified source files and a new output
directory outside the repository:

```powershell
python phishing_validation.py --reproduce-final-holdout --reproduction-output-dir D:\private\spaphish-reproduction
```

That action cannot overwrite the committed result and should not be used for
tuning or as a replacement evaluation.
