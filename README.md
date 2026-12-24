# Phishing Email Detection: Fixing a Misleading 100%

The first version of this project got every test email right. That score was wrong: the 2,000 emails were only about 100 different ones, and every test email was also in the training data.

This version uses real Spanish emails, removes that problem, and shows what the model catches and what it misses.

**On later emails, the model caught 316 of 423 phishing emails, missed 107, and flagged none of the 92 legitimate ones.** It can help decide what to review first. It should not block emails on its own.

**My work (2026):** I found the repeated emails behind the 100% score, rebuilt the test on real emails, and wrote up what the model misses, with AI help.

## Results

| | First version | This version |
|---|---|---|
| Data | 2,000 rows, about 100 different emails | 1,395 emails from [SpaPhish v5](https://doi.org/10.17632/hz2d6gz7pc.5), no exact duplicates |
| Test emails also in training | All of them | None, and very similar emails stay on the same side |
| Test | Random split | 515 later emails, scored once |
| Phishing caught | 100% | 75% |

![Results on the later emails](results/final_holdout_confusion_matrix.png)

**Why not accuracy?** The model has 79% accuracy, but calling every email phishing would get 82%, because most of the test emails are phishing. It would also flag all 92 legitimate emails, so accuracy is the wrong number to trust here.

## Example: a phishing email the model missed

A short, urgent message mentioned 24 hours and asked the user to update their storage access. The model scored it 0.499, just under the 0.5 limit, so it was marked legitimate.

| Question | Answer |
|---|---|
| What does the text show? | Urgency and a request to update an account |
| What is still unknown? | The real sender, where the link goes, and if the user expected it |
| What should an analyst do? | Not use the link, and check the account through the normal service |

[All 8 validation errors and 3 of the final misses](ERROR_CASEBOOK.md) are written up the same way.

## Skills and evidence

| Skill | How it was used | Evidence |
|---|---|---|
| Data checking | Found the repeated emails behind the 100% score | [Dataset notes](data/DATASET_SOURCE.md#previous-dataset) |
| Phishing triage | Wrote what the text shows, what is missing and the next step for 11 errors | [Error casebook](ERROR_CASEBOOK.md) |
| Python and scikit-learn | TF-IDF and Logistic Regression, with file hash checks | [phishing_validation.py](phishing_validation.py) |
| Fair testing | Similar emails kept together, later emails kept for one final test | [Split file](results/split_manifest.csv), [final metrics](results/final_holdout_metrics.csv) |
| Automated tests | 32 tests, run on Windows and Linux | [Tests](tests/test_project.py), [CI](.github/workflows/ci.yml) |

## Limits

- The model only reads the subject and body. It can't check the sender, links, attachments, or SPF, DKIM and DMARC.
- All emails come from one Spanish dataset, so the results may not hold for other languages or companies.
- A low score does not mean an email is safe.

[All limits and full metrics](MODEL_CARD.md)

## More

[Run the project](RUN.md) | [Dataset source and privacy](data/DATASET_SOURCE.md)

The raw emails are not in this repository. The 515 test emails are 511 from 2025 and 4 older ones that were kept with similar 2025 emails.

This started as an academic project and was rebuilt in 2026. AI tools were used for parts of the code, tests, analysis and documentation.
