"""Reproducible SpaPhish v5 checks and development evaluation."""

import argparse
import hashlib
import html
import json
import re
import unicodedata
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.metrics.pairwise import cosine_similarity
from sklearn.model_selection import train_test_split
from sklearn.naive_bayes import MultinomialNB


ROOT = Path(__file__).resolve().parent
DEFAULT_DATASET = ROOT / "data" / "external" / "spaphish" / "Spaphish dataset - DiB.csv"
DEFAULT_MANIFEST = ROOT / "data" / "spaphish_v5_manifest.json"
DEFAULT_RESULTS = ROOT / "results"
DEFAULT_SPLIT_MANIFEST = DEFAULT_RESULTS / "split_manifest.csv"
PRIVATE_FINAL_PREDICTIONS = ROOT / "data" / "derived" / "final_holdout_predictions.csv"

RANDOM_SEED = 42
HOLDOUT_YEAR = 2025
CAMPAIGN_SIMILARITY_THRESHOLD = 0.90
VALIDATION_FRACTION = 0.20
FINAL_HOLDOUT_LOCKED = True
CAMPAIGN_ANALYZER = "char_wb"
CAMPAIGN_NGRAM_RANGE = (3, 5)
CAMPAIGN_MIN_DF = 2
CAMPAIGN_MAX_FEATURES = 30000
CAMPAIGN_SUBLINEAR_TF = True
WORD_TFIDF_NGRAM_RANGE = (1, 2)
WORD_TFIDF_MIN_DF = 2
WORD_TFIDF_MAX_FEATURES = 15000
WORD_TFIDF_SUBLINEAR_TF = True
PRIMARY_MODEL_CLASS_WEIGHT = "balanced"
PRIMARY_MODEL_MAX_ITER = 1000
REPRODUCTION_FINAL_PREFIX = "reproduction_final_holdout"

EXPECTED_COLUMNS = [
    "hash",
    "subject",
    "body",
    "date",
    "url_count",
    "urls",
    "attachments_count",
    "attachments_types",
    "attachments_total_size",
    "attachments_sizes",
    "hops_count",
    "Label",
    "authority_A",
    "justif_authority_A",
    "social_proof_A",
    "justif_social_proof_A",
    "liking_similarity_deception_A",
    "justif_liking_similarity_deception_A",
    "commitment_integrity_reciprocation_A",
    "justif_commitment_integrity_reciprocation_A",
    "distraction_A",
    "justif_distraction_A",
    "authority_B",
    "justif_authority_B",
    "social_proof_B",
    "justif_social_proof_B",
    "liking_similarity_deception_B",
    "justif_liking_similarity_deception_B",
    "commitment_integrity_reciprocation_B",
    "justif_commitment_integrity_reciprocation_B",
    "distraction_B",
    "justif_distraction_B",
    "authority_C",
    "justif_authority_C",
    "social_proof_C",
    "justif_social_proof_C",
    "liking_similarity_deception_C",
    "justif_liking_similarity_deception_C",
    "commitment_integrity_reciprocation_C",
    "justif_commitment_integrity_reciprocation_C",
    "distraction_C",
    "justif_distraction_C",
    "authority",
    "social_proof",
    "liking_similarity_deception",
    "commitment_integrity_reciprocation",
    "distraction",
]

PREDICTION_COLUMNS = ["subject", "body"]
ANNOTATION_COLUMNS = EXPECTED_COLUMNS[12:]
SAFE_SPLIT_COLUMNS = ["hash", "campaign_group", "Label", "date_year", "split"]
SAFE_METRIC_COLUMNS = [
    "model",
    "partition",
    "accuracy",
    "balanced_accuracy",
    "precision",
    "recall",
    "f1",
    "roc_auc",
    "true_negative",
    "false_positive",
    "false_negative",
    "true_positive",
    "legitimate_support",
    "phishing_support",
]
SAFE_TRIAGE_COLUMNS = [
    "case_id",
    "actual_label",
    "predicted_label",
    "model_review_score",
    "sanitized_excerpt",
    "selected_influential_terms",
    "influential_term_direction",
    "visible_text_evidence",
    "likely_model_mistake",
    "evidence_not_available",
    "recommended_review",
    "limitation",
]
SAFE_ERROR_SUMMARY_COLUMNS = [
    "actual_label",
    "predicted_label",
    "error_count",
]
SAFE_CONFUSION_COLUMNS = [
    "actual_label",
    "predicted_label",
    "count",
]
PRIVATE_FINAL_PREDICTION_COLUMNS = [
    "hash",
    "actual_label",
    "predicted_label",
    "model_review_score",
]

# These notes were manually reviewed from the eight pre-2025 validation errors.
# They intentionally use no raw text, names, organizations, addresses, or URLs.
TRIAGE_CASE_NOTES = {
    "VAL-FP-01": {
        "sanitized_excerpt": "[Redacted account-security code message with a self-service link.]",
        "selected_influential_terms": "cuenta; seguridad; clic",
        "selected_term_directions": {
            "cuenta": "phishing",
            "seguridad": "phishing",
            "clic": "phishing",
        },
        "influential_term_direction": "The listed terms had positive contributions toward the phishing class in this fitted development model.",
        "visible_text_evidence": "Account-security wording, a code, and a self-service link are visible.",
        "likely_model_mistake": "Security and click language overlaps with phishing patterns.",
        "evidence_not_available": "Sender identity, link destination, authentication results, and user context.",
        "recommended_review": "Check sender-domain alignment and whether the account event was expected before escalation.",
        "limitation": "Text alone cannot verify sender ownership or the final link destination.",
    },
    "VAL-FP-02": {
        "sanitized_excerpt": "[Redacted payment-receipt message with transaction and total details.]",
        "selected_influential_terms": "pago; cuenta; transacción; tarjeta",
        "selected_term_directions": {
            "pago": "phishing",
            "cuenta": "phishing",
            "transacción": "phishing",
            "tarjeta": "phishing",
        },
        "influential_term_direction": "The listed terms had positive contributions toward the phishing class in this fitted development model.",
        "visible_text_evidence": "Payment, transaction, account, and card wording are visible.",
        "likely_model_mistake": "Payment language can appear in both legitimate receipts and phishing lures.",
        "evidence_not_available": "Sender identity, payment history, link destination, and recipient expectation.",
        "recommended_review": "Verify the sender through a trusted channel and compare with an expected receipt.",
        "limitation": "The text does not confirm whether a real payment occurred.",
    },
    "VAL-FN-01": {
        "sanitized_excerpt": "[Redacted low-cost trial offer with several links.]",
        "selected_influential_terms": "here; mail; drive",
        "selected_term_directions": {
            "here": "phishing",
            "mail": "legitimate",
            "drive": "legitimate",
        },
        "influential_term_direction": "'here' had a positive contribution toward phishing; 'mail' and 'drive' had negative contributions in this fitted development model.",
        "visible_text_evidence": "A low-cost trial offer, several links, and persuasive marketing language are visible.",
        "likely_model_mistake": "The message resembles a normal newsletter or marketing message.",
        "evidence_not_available": "Sender reputation, destination domains, subscription history, and user expectation.",
        "recommended_review": "Review destinations and sender reputation before deciding whether it is an unwanted promotion or phishing.",
        "limitation": "Text alone cannot establish whether the offer is legitimate.",
    },
    "VAL-FN-02": {
        "sanitized_excerpt": "[Redacted threatening message demanding cryptocurrency payment.]",
        "selected_influential_terms": "cuenta; hemos; usd",
        "selected_term_directions": {
            "cuenta": "phishing",
            "hemos": "phishing",
            "usd": "phishing",
        },
        "influential_term_direction": "The listed terms had positive contributions toward the phishing class in this fitted development model.",
        "visible_text_evidence": "Threats, a claimed compromise, urgency, and a payment demand are visible.",
        "likely_model_mistake": "A long narrative with many common words received a low review score.",
        "evidence_not_available": "Sender, headers, payment-request details, and related campaign reports.",
        "recommended_review": "Escalate for threat and extortion review; preserve the message and check account exposure safely.",
        "limitation": "The visible text cannot prove a compromise actually occurred.",
    },
    "VAL-FN-03": {
        "sanitized_excerpt": "[Redacted short invoice notice with an attachment and a password.]",
        "selected_influential_terms": "factura; archivo adjunto; archivo",
        "selected_term_directions": {
            "factura": "phishing",
            "archivo adjunto": "phishing",
            "archivo": "phishing",
        },
        "influential_term_direction": "The listed terms had positive contributions toward the phishing class in this fitted development model.",
        "visible_text_evidence": "An invoice reference, attachment reference, and password are visible.",
        "likely_model_mistake": "The short message has too little context for the model to separate it reliably.",
        "evidence_not_available": "Attachment file details, sender identity, invoice history, and recipient expectation.",
        "recommended_review": "Treat the attachment as suspicious until the sender and invoice are independently verified.",
        "limitation": "The visible text cannot show whether the attachment is harmful.",
    },
    "VAL-FN-04": {
        "sanitized_excerpt": "[Redacted prize notice that requests personal details by email.]",
        "selected_influential_terms": "ganador; envíe; cuenta",
        "selected_term_directions": {
            "ganador": "phishing",
            "envíe": "phishing",
            "cuenta": "phishing",
        },
        "influential_term_direction": "The listed terms had positive contributions toward the phishing class in this fitted development model.",
        "visible_text_evidence": "A prize claim and a request for personal details are visible.",
        "likely_model_mistake": "Mixed warning and prize language reduced the model review score.",
        "evidence_not_available": "Sender identity, reply-to address, message routing, and whether a contest was entered.",
        "recommended_review": "Escalate for personal-data collection review and verify through an official channel.",
        "limitation": "The text does not prove who sent the message.",
    },
    "VAL-FN-05": {
        "sanitized_excerpt": "[Redacted unexpected personal message asking for a reply.]",
        "selected_influential_terms": "tengo; contigo; por favor",
        "selected_term_directions": {
            "tengo": "phishing",
            "contigo": "phishing",
            "por favor": "phishing",
        },
        "influential_term_direction": "The listed terms had positive contributions toward the phishing class in this fitted development model.",
        "visible_text_evidence": "An unexpected personal contact and a request for a reply are visible.",
        "likely_model_mistake": "The text contains few direct phishing indicators and resembles informal correspondence.",
        "evidence_not_available": "Sender identity, prior relationship, reply-to address, routing, and campaign reports.",
        "recommended_review": "Check whether the sender and relationship are expected before escalation.",
        "limitation": "The text alone cannot establish malicious intent or the dataset label's full context.",
    },
    "VAL-FN-06": {
        "sanitized_excerpt": "[Redacted invoice and payment-administration request.]",
        "selected_influential_terms": "cfdi; factura; entrega; pago",
        "selected_term_directions": {
            "cfdi": "phishing",
            "factura": "phishing",
            "entrega": "phishing",
            "pago": "phishing",
        },
        "influential_term_direction": "The listed terms had positive contributions toward the phishing class in this fitted development model.",
        "visible_text_evidence": "Invoice, payment, delivery, and a request to reply through the email channel are visible.",
        "likely_model_mistake": "Detailed business-administration language resembles a legitimate supplier message.",
        "evidence_not_available": "Sender domain, recipient relationship, invoice history, and attachment or payment context.",
        "recommended_review": "Verify the request through a known supplier contact before changing payment or invoice records.",
        "limitation": "Text alone cannot confirm a real business relationship or payment request.",
    },
}

HTML_TAG_PATTERN = re.compile(r"<[^>\n]+>")
HTML_TAG_NAME_PATTERN = re.compile(r"<\s*/?\s*[A-Za-z][A-Za-z0-9]*\b")
URL_PATTERN = re.compile(r"(?i)\b(?:https?://|www\.)\S+")
EMAIL_PATTERN = re.compile(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b")
NUMBER_PATTERN = re.compile(r"\b\d+\b")
PUNCTUATION_PATTERN = re.compile(r"[^\w\s<>]", re.UNICODE)
WHITESPACE_PATTERN = re.compile(r"\s+")


def load_manifest(manifest_path=DEFAULT_MANIFEST):
    """Load the small committed source and checksum manifest."""
    with Path(manifest_path).open(encoding="utf-8") as handle:
        return json.load(handle)


def file_sha256(file_path):
    """Calculate a SHA-256 value without loading the complete file into memory."""
    digest = hashlib.sha256()
    with Path(file_path).open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def missing_data_message(external_dir, manifest_path=DEFAULT_MANIFEST):
    """Return download instructions if any SpaPhish file is missing."""
    missing = []
    for expected in load_manifest(manifest_path)["files"]:
        if not (Path(external_dir) / expected["filename"]).is_file():
            missing.append(expected["filename"])

    if not missing:
        return ""

    return (
        "The SpaPhish data is not in this repository.\n"
        "1. Download version 5 from https://data.mendeley.com/datasets/hz2d6gz7pc/5\n"
        f"2. Put these files in {external_dir}:\n   "
        + "\n   ".join(missing)
        + "\nThe tests can run without the data: python -m unittest discover -s tests\n"
    )


def verify_external_files(external_dir, manifest_path=DEFAULT_MANIFEST):
    """Verify every required local SpaPhish file against the official manifest."""
    manifest = load_manifest(manifest_path)
    checks = []

    for expected in manifest["files"]:
        file_path = Path(external_dir) / expected["filename"]
        exists = file_path.is_file()
        actual_size = file_path.stat().st_size if exists else None
        actual_hash = file_sha256(file_path) if exists else None
        checks.append(
            {
                "filename": expected["filename"],
                "exists": exists,
                "expected_bytes": expected["bytes"],
                "actual_bytes": actual_size,
                "expected_sha256": expected["sha256"],
                "actual_sha256": actual_hash,
                "matches": (
                    exists
                    and actual_size == expected["bytes"]
                    and actual_hash == expected["sha256"]
                ),
            }
        )

    if not all(check["matches"] for check in checks):
        failed = [check["filename"] for check in checks if not check["matches"]]
        raise ValueError(f"SpaPhish file verification failed: {failed}")

    return pd.DataFrame(checks)


def validate_spaphish(df, expected_rows=1395):
    """Validate the fixed SpaPhish schema, labels, and required content."""
    if list(df.columns) != EXPECTED_COLUMNS:
        raise ValueError("SpaPhish v5 columns do not match the expected 47-column schema.")
    if len(df) != expected_rows:
        raise ValueError(
            f"Expected {expected_rows:,} SpaPhish rows, found {len(df):,}."
        )
    if df["Label"].isna().any() or set(df["Label"].unique()) != {0, 1}:
        raise ValueError("SpaPhish labels must be complete binary values 0 and 1.")

    no_subject = df["subject"].fillna("").astype(str).str.strip().eq("")
    no_body = df["body"].fillna("").astype(str).str.strip().eq("")
    if (no_subject & no_body).any():
        raise ValueError("Every message must contain a subject or body.")

    return df


def load_spaphish(data_path=DEFAULT_DATASET):
    """Load SpaPhish v5 and enforce the fixed schema and target rules."""
    df = pd.read_csv(data_path, encoding="utf-8-sig", sep=",")
    return validate_spaphish(df)


def load_split_manifest(split_path=DEFAULT_SPLIT_MANIFEST):
    """Load the frozen split manifest and confirm group-level isolation."""
    split_frame = pd.read_csv(split_path)
    if list(split_frame.columns) != SAFE_SPLIT_COLUMNS:
        raise ValueError("The split manifest has an unexpected schema.")
    if split_frame["hash"].duplicated().any():
        raise ValueError("The split manifest contains duplicate record hashes.")
    group_splits = split_frame.groupby("campaign_group")["split"].nunique()
    if group_splits.gt(1).any():
        raise ValueError("A campaign group crosses evaluation partitions.")
    return split_frame


def load_development_rows(data_path=DEFAULT_DATASET, split_path=DEFAULT_SPLIT_MANIFEST):
    """Load only the frozen training and validation records for development work."""
    split_frame = load_split_manifest(split_path)

    development_split = split_frame[
        split_frame["split"].isin(["train", "validation"])
    ].copy()
    if development_split.empty:
        raise ValueError("The split manifest does not contain development records.")
    allowed_hashes = set(development_split["hash"])
    copied_rows = []
    for chunk in pd.read_csv(
        data_path,
        encoding="utf-8-sig",
        usecols=["hash", "subject", "body", "Label"],
        chunksize=200,
    ):
        development_chunk = chunk[chunk["hash"].isin(allowed_hashes)].copy()
        if not development_chunk.empty:
            copied_rows.append(development_chunk)

    development_rows = pd.concat(copied_rows, ignore_index=True)
    development_rows = development_rows.merge(
        development_split[["hash", "split", "Label"]],
        on="hash",
        suffixes=("", "_manifest"),
        validate="one_to_one",
    )
    if not development_rows["Label"].eq(development_rows["Label_manifest"]).all():
        raise ValueError("The CSV labels do not match the frozen split manifest.")
    development_rows = development_rows.drop(columns="Label_manifest")

    if set(development_rows["hash"]) != allowed_hashes:
        raise ValueError("The external CSV does not match the frozen development hashes.")
    if not development_rows["split"].isin(["train", "validation"]).all():
        raise ValueError("Development evaluation attempted to load a non-development partition.")

    return development_rows


def load_final_evaluation_rows(data_path=DEFAULT_DATASET, split_path=DEFAULT_SPLIT_MANIFEST):
    """Load permitted development rows and the locked 2025 holdout."""
    split_frame = load_split_manifest(split_path)
    allowed_splits = {"train", "validation", "locked_2025_holdout"}
    evaluation_split = split_frame[split_frame["split"].isin(allowed_splits)].copy()
    if not evaluation_split["split"].eq("locked_2025_holdout").any():
        raise ValueError("The locked 2025 holdout is missing from the split manifest.")

    allowed_hashes = set(evaluation_split["hash"])
    copied_rows = []
    for chunk in pd.read_csv(
        data_path,
        encoding="utf-8-sig",
        usecols=["hash", "subject", "body", "Label"],
        chunksize=200,
    ):
        evaluation_chunk = chunk[chunk["hash"].isin(allowed_hashes)].copy()
        if not evaluation_chunk.empty:
            copied_rows.append(evaluation_chunk)

    evaluation_rows = pd.concat(copied_rows, ignore_index=True).merge(
        evaluation_split[["hash", "split", "Label"]],
        on="hash",
        suffixes=("", "_manifest"),
        validate="one_to_one",
    )
    if not evaluation_rows["Label"].eq(evaluation_rows["Label_manifest"]).all():
        raise ValueError("The CSV labels do not match the frozen split manifest.")
    evaluation_rows = evaluation_rows.drop(columns="Label_manifest")
    if set(evaluation_rows["hash"]) != allowed_hashes:
        raise ValueError("The external CSV does not match the frozen evaluation hashes.")
    if evaluation_rows["split"].eq("excluded_undated").any():
        raise ValueError("Undated excluded records cannot enter final evaluation.")
    return evaluation_rows


def clean_visible_text(subject, body):
    """Create simple Spanish-safe visible text from subject and body."""
    subject_text = "" if pd.isna(subject) else str(subject)
    body_text = "" if pd.isna(body) else str(body)
    text = f"{subject_text}\n{body_text}"
    text = html.unescape(text)
    text = unicodedata.normalize("NFKC", text)
    text = HTML_TAG_PATTERN.sub(" ", text)
    return WHITESPACE_PATTERN.sub(" ", text).strip()


def combine_visible_text(df):
    """Combine only the two permitted prediction fields."""
    return df.apply(
        lambda row: clean_visible_text(row["subject"], row["body"]),
        axis=1,
    )


def exact_duplicate_key(subject, body):
    """Return the unmodified subject and body key used for exact checks."""
    subject_text = "" if pd.isna(subject) else str(subject)
    body_text = "" if pd.isna(body) else str(body)
    return f"{subject_text}\n{body_text}"


def normalized_duplicate_key(subject, body):
    """Return the frozen normalized key used for duplicate and campaign checks."""
    text = clean_visible_text(subject, body).lower()
    text = URL_PATTERN.sub(" <url> ", text)
    text = EMAIL_PATTERN.sub(" <email> ", text)
    text = NUMBER_PATTERN.sub(" <num> ", text)
    text = PUNCTUATION_PATTERN.sub(" ", text)
    return WHITESPACE_PATTERN.sub(" ", text).strip()


def duplicate_statistics(keys, labels):
    """Summarize repeated keys and conflicting labels."""
    key_frame = pd.DataFrame({"key": keys, "Label": labels})
    sizes = key_frame["key"].value_counts()
    duplicate_groups = sizes[sizes > 1]
    label_counts = key_frame.groupby("key")["Label"].nunique()
    conflicts = label_counts[label_counts > 1]

    return {
        "unique": int(key_frame["key"].nunique()),
        "duplicate_groups": int(len(duplicate_groups)),
        "affected_rows": int(duplicate_groups.sum()),
        "redundant_rows": int((duplicate_groups - 1).sum()),
        "maximum_group_size": int(sizes.max()),
        "conflicting_label_groups": int(len(conflicts)),
    }


def _find_group(parent, index):
    """Find the current connected-group root."""
    while parent[index] != index:
        parent[index] = parent[parent[index]]
        index = parent[index]
    return index


def _join_groups(parent, first, second):
    """Join two connected groups."""
    first_root = _find_group(parent, first)
    second_root = _find_group(parent, second)
    if first_root != second_root:
        parent[second_root] = first_root


def build_campaign_groups(df, threshold=CAMPAIGN_SIMILARITY_THRESHOLD):
    """Build conservative candidate campaign groups from normalized visible text."""
    campaign_text = df.apply(
        lambda row: normalized_duplicate_key(row["subject"], row["body"]),
        axis=1,
    )
    vectorizer = TfidfVectorizer(
        analyzer=CAMPAIGN_ANALYZER,
        ngram_range=CAMPAIGN_NGRAM_RANGE,
        min_df=CAMPAIGN_MIN_DF,
        max_features=CAMPAIGN_MAX_FEATURES,
        sublinear_tf=CAMPAIGN_SUBLINEAR_TF,
    )
    campaign_features = vectorizer.fit_transform(campaign_text)
    similarities = cosine_similarity(campaign_features, dense_output=True)

    parent = list(range(len(df)))
    similar_pairs = 0
    cross_label_pairs = 0

    for first in range(len(df)):
        matching = np.where(similarities[first, first + 1 :] >= threshold)[0]
        for second in matching + first + 1:
            similar_pairs += 1
            if df.iloc[first]["Label"] != df.iloc[second]["Label"]:
                cross_label_pairs += 1
            _join_groups(parent, first, int(second))

    roots = [_find_group(parent, index) for index in range(len(df))]
    root_members = {}
    for index, root in enumerate(roots):
        root_members.setdefault(root, []).append(index)

    stable_names = {}
    for root, members in root_members.items():
        smallest_hash = min(df.iloc[members]["hash"])
        stable_names[root] = f"campaign_{smallest_hash[:16]}"

    groups = pd.Series(
        [stable_names[root] for root in roots],
        index=df.index,
        name="campaign_group",
    )
    group_frame = pd.DataFrame({"campaign_group": groups, "Label": df["Label"]})
    group_summary = group_frame.groupby("campaign_group").agg(
        rows=("Label", "size"),
        labels=("Label", "nunique"),
        label=("Label", "first"),
    )
    repeated = group_summary[group_summary["rows"] > 1]

    stats = {
        "threshold": threshold,
        "all_groups": int(len(group_summary)),
        "candidate_multi_message_groups": int(len(repeated)),
        "affected_rows": int(repeated["rows"].sum()),
        "redundant_rows": int((repeated["rows"] - 1).sum()),
        "maximum_group_size": int(group_summary["rows"].max()),
        "conflicting_label_groups": int((group_summary["labels"] > 1).sum()),
        "similar_pairs": int(similar_pairs),
        "cross_label_pairs": int(cross_label_pairs),
        "legitimate_multi_message_groups": int(
            ((group_summary["label"] == 0) & (group_summary["rows"] > 1)).sum()
        ),
        "phishing_multi_message_groups": int(
            ((group_summary["label"] == 1) & (group_summary["rows"] > 1)).sum()
        ),
        "legitimate_rows_in_multi_groups": int(
            group_summary.loc[
                (group_summary["label"] == 0) & (group_summary["rows"] > 1),
                "rows",
            ].sum()
        ),
        "phishing_rows_in_multi_groups": int(
            group_summary.loc[
                (group_summary["label"] == 1) & (group_summary["rows"] > 1),
                "rows",
            ].sum()
        ),
    }
    return groups, stats


def assign_temporal_splits(df, campaign_groups):
    """Assign frozen train, validation, locked holdout, and undated partitions."""
    split_frame = pd.DataFrame(
        {
            "hash": df["hash"],
            "campaign_group": campaign_groups,
            "Label": df["Label"],
            "parsed_date": pd.to_datetime(df["date"], dayfirst=True, errors="coerce"),
        }
    )
    label_counts = split_frame.groupby("campaign_group")["Label"].nunique()
    conflicts = label_counts[label_counts > 1]
    if not conflicts.empty:
        raise ValueError(
            "Candidate campaign groups contain conflicting labels and must be quarantined."
        )

    group_dates = split_frame.groupby("campaign_group")["parsed_date"]
    latest_group_date = group_dates.max()
    group_has_undated = group_dates.apply(lambda values: values.isna().any())
    holdout_groups = set(
        latest_group_date[latest_group_date.dt.year == HOLDOUT_YEAR].index
    )
    mixed_undated_groups = set(
        group_has_undated[
            group_has_undated
            & latest_group_date.notna()
            & (latest_group_date.dt.year < HOLDOUT_YEAR)
        ].index
    )
    holdout_mask = split_frame["campaign_group"].isin(holdout_groups)
    dated_pre_2025_mask = (
        ~holdout_mask
        & ~split_frame["campaign_group"].isin(mixed_undated_groups)
        & split_frame["parsed_date"].notna()
        & (split_frame["parsed_date"].dt.year < HOLDOUT_YEAR)
    )

    development_groups = (
        split_frame.loc[dated_pre_2025_mask, ["campaign_group", "Label"]]
        .drop_duplicates("campaign_group")
        .reset_index(drop=True)
    )
    train_groups, validation_groups = train_test_split(
        development_groups["campaign_group"],
        test_size=VALIDATION_FRACTION,
        random_state=RANDOM_SEED,
        stratify=development_groups["Label"],
    )

    split_frame["split"] = "excluded_undated"
    split_frame.loc[holdout_mask, "split"] = "locked_2025_holdout"
    split_frame.loc[
        dated_pre_2025_mask
        & split_frame["campaign_group"].isin(set(train_groups)),
        "split",
    ] = "train"
    split_frame.loc[
        dated_pre_2025_mask
        & split_frame["campaign_group"].isin(set(validation_groups)),
        "split",
    ] = "validation"
    split_frame["date_year"] = split_frame["parsed_date"].dt.year.astype("Int64")

    group_partition_counts = split_frame.groupby("campaign_group")["split"].nunique()
    if group_partition_counts.gt(1).any():
        raise ValueError("A campaign group crosses evaluation partitions.")
    holdout_years = split_frame.loc[
        split_frame["split"] == "locked_2025_holdout",
        "parsed_date",
    ].dt.year
    if not holdout_years.eq(HOLDOUT_YEAR).any():
        raise ValueError("The locked holdout does not contain a 2025 message.")

    return split_frame


def vectorize_train_validation(train_text, validation_text):
    """Fit word TF-IDF on training text and transform validation text."""
    vectorizer = TfidfVectorizer(
        ngram_range=WORD_TFIDF_NGRAM_RANGE,
        min_df=WORD_TFIDF_MIN_DF,
        max_features=WORD_TFIDF_MAX_FEATURES,
        sublinear_tf=WORD_TFIDF_SUBLINEAR_TF,
    )
    train_features = vectorizer.fit_transform(train_text)
    validation_features = vectorizer.transform(validation_text)
    return vectorizer, train_features, validation_features


def fit_primary_validation_model(development_rows):
    """Fit the Logistic Regression model on training rows only."""
    required_columns = {"hash", "subject", "body", "Label", "split"}
    if not required_columns.issubset(development_rows.columns):
        raise ValueError("Development rows are missing required columns.")
    if not development_rows["split"].isin(["train", "validation"]).all():
        raise ValueError("The final holdout cannot enter development model fitting.")

    train_mask = development_rows["split"].eq("train")
    validation_mask = development_rows["split"].eq("validation")
    visible_text = combine_visible_text(development_rows)
    vectorizer, train_features, validation_features = vectorize_train_validation(
        visible_text.loc[train_mask],
        visible_text.loc[validation_mask],
    )
    model = LogisticRegression(
        class_weight=PRIMARY_MODEL_CLASS_WEIGHT,
        max_iter=PRIMARY_MODEL_MAX_ITER,
        random_state=RANDOM_SEED,
    )
    model.fit(train_features, development_rows.loc[train_mask, "Label"])
    predictions = model.predict(validation_features)
    review_scores = model.predict_proba(validation_features)[:, 1]
    validation_labels = development_rows.loc[validation_mask, "Label"]
    metrics = pd.DataFrame(
        [
            _model_metrics(
                "Logistic Regression",
                validation_labels,
                predictions,
                review_scores,
            )
        ],
        columns=SAFE_METRIC_COLUMNS,
    )
    validation_cases = development_rows.loc[
        validation_mask,
        ["hash", "Label"],
    ].copy()
    validation_cases["validation_position"] = range(len(validation_cases))
    validation_cases["predicted_label"] = predictions
    validation_cases["model_review_score"] = review_scores

    return metrics, {
        "model": model,
        "vectorizer": vectorizer,
        "validation_cases": validation_cases,
        "validation_features": validation_features,
        "train_hashes": set(development_rows.loc[train_mask, "hash"]),
        "validation_hashes": set(development_rows.loc[validation_mask, "hash"]),
    }


def build_sanitized_validation_triage(
    validation_cases,
    vectorizer=None,
    model=None,
    validation_features=None,
):
    """Turn reviewed validation errors into safe case cards without raw text."""
    errors = validation_cases[
        validation_cases["Label"].ne(validation_cases["predicted_label"])
    ].copy()
    errors = errors.sort_values(["Label", "model_review_score", "hash"])
    errors["error_kind"] = np.where(errors["Label"].eq(0), "FP", "FN")
    errors["case_number"] = errors.groupby("error_kind").cumcount() + 1
    errors["case_id"] = errors.apply(
        lambda row: f"VAL-{row['error_kind']}-{int(row['case_number']):02d}",
        axis=1,
    )

    expected_case_ids = set(TRIAGE_CASE_NOTES)
    if set(errors["case_id"]) != expected_case_ids:
        raise ValueError(
            "Validation errors do not match the manually reviewed case set. "
            "Review the result before publishing new case notes."
        )

    rows = []
    for _, error in errors.iterrows():
        note = TRIAGE_CASE_NOTES[error["case_id"]]
        if vectorizer is not None and model is not None and validation_features is not None:
            feature_row = validation_features.getrow(error["validation_position"])
            feature_names = vectorizer.get_feature_names_out()
            contributions = feature_row.data * model.coef_[0][feature_row.indices]
            term_contributions = {
                term: contribution
                for term, contribution in zip(
                    feature_names[feature_row.indices], contributions
                )
                if contribution != 0
            }
            selected_terms = {
                value.strip() for value in note["selected_influential_terms"].split(";")
            }
            expected_directions = note["selected_term_directions"]
            if selected_terms != set(expected_directions):
                raise ValueError(
                    "Reviewed influential-term directions must cover exactly the selected terms."
                )
            if not selected_terms.issubset(term_contributions):
                raise ValueError(
                    "A reviewed influential term is not present in its validation row."
                )
            for term, expected_direction in expected_directions.items():
                contribution = term_contributions[term]
                has_expected_direction = (
                    contribution > 0
                    if expected_direction == "phishing"
                    else contribution < 0
                )
                if expected_direction not in {"phishing", "legitimate"}:
                    raise ValueError("Unknown reviewed influential-term direction.")
                if not has_expected_direction:
                    raise ValueError(
                        "A reviewed influential-term direction does not match its "
                        "fitted development-model contribution."
                    )
        rows.append(
            {
                "case_id": error["case_id"],
                "actual_label": "legitimate" if error["Label"] == 0 else "phishing",
                "predicted_label": (
                    "legitimate" if error["predicted_label"] == 0 else "phishing"
                ),
                "model_review_score": float(error["model_review_score"]),
                **note,
            }
        )

    triage = pd.DataFrame(rows, columns=SAFE_TRIAGE_COLUMNS)
    for column in SAFE_TRIAGE_COLUMNS[4:]:
        if triage[column].astype(str).str.contains(URL_PATTERN).any():
            raise ValueError("Unsafe URL text was found in the sanitized triage output.")
        if triage[column].astype(str).str.contains(EMAIL_PATTERN).any():
            raise ValueError("Unsafe email text was found in the sanitized triage output.")

    return triage


def build_error_summary(validation_cases):
    """Create a small aggregate summary of validation mistakes."""
    errors = validation_cases[
        validation_cases["Label"].ne(validation_cases["predicted_label"])
    ].copy()
    errors["actual_label"] = np.where(
        errors["Label"].eq(0), "legitimate", "phishing"
    )
    errors["predicted_label"] = np.where(
        errors["predicted_label"].eq(0), "legitimate", "phishing"
    )
    return (
        errors.groupby(["actual_label", "predicted_label"])
        .size()
        .reset_index(name="error_count")
        .reindex(columns=SAFE_ERROR_SUMMARY_COLUMNS)
    )


def build_confusion_table(validation_cases):
    """Create a safe, aggregate confusion matrix for the primary model."""
    table = pd.crosstab(
        validation_cases["Label"],
        validation_cases["predicted_label"],
    ).reindex(index=[0, 1], columns=[0, 1], fill_value=0)
    rows = []
    for actual_label in [0, 1]:
        for predicted_label in [0, 1]:
            rows.append(
                {
                    "actual_label": (
                        "legitimate" if actual_label == 0 else "phishing"
                    ),
                    "predicted_label": (
                        "legitimate" if predicted_label == 0 else "phishing"
                    ),
                    "count": int(table.loc[actual_label, predicted_label]),
                }
            )
    return pd.DataFrame(rows, columns=SAFE_CONFUSION_COLUMNS)


def _model_metrics(model_name, actual, predicted, review_scores, partition="pre_2025_validation"):
    """Return one safe aggregate metrics row."""
    matrix = confusion_matrix(actual, predicted, labels=[0, 1])
    true_negative, false_positive, false_negative, true_positive = matrix.ravel()
    return {
        "model": model_name,
        "partition": partition,
        "accuracy": accuracy_score(actual, predicted),
        "balanced_accuracy": balanced_accuracy_score(actual, predicted),
        "precision": precision_score(actual, predicted, zero_division=0),
        "recall": recall_score(actual, predicted, zero_division=0),
        "f1": f1_score(actual, predicted, zero_division=0),
        "roc_auc": roc_auc_score(actual, review_scores),
        "true_negative": int(true_negative),
        "false_positive": int(false_positive),
        "false_negative": int(false_negative),
        "true_positive": int(true_positive),
        "legitimate_support": int((actual == 0).sum()),
        "phishing_support": int((actual == 1).sum()),
    }


def run_development_evaluation(df, split_frame):
    """Train and evaluate only on the pre-2025 development partitions."""
    if list(PREDICTION_COLUMNS) != ["subject", "body"]:
        raise ValueError("Development prediction columns have changed.")

    train_mask = split_frame["split"].eq("train")
    validation_mask = split_frame["split"].eq("validation")
    if split_frame.loc[train_mask | validation_mask, "split"].str.contains(
        "holdout"
    ).any():
        raise ValueError("The final holdout cannot enter development evaluation.")

    visible_text = combine_visible_text(df)
    train_text = visible_text.loc[train_mask]
    validation_text = visible_text.loc[validation_mask]
    train_labels = df.loc[train_mask, "Label"]
    validation_labels = df.loc[validation_mask, "Label"]

    vectorizer, train_features, validation_features = vectorize_train_validation(
        train_text,
        validation_text,
    )

    lr_model = LogisticRegression(
        class_weight=PRIMARY_MODEL_CLASS_WEIGHT,
        max_iter=PRIMARY_MODEL_MAX_ITER,
        random_state=RANDOM_SEED,
    )
    nb_model = MultinomialNB()
    rows = []

    for model_name, model in [
        ("Logistic Regression", lr_model),
        ("Multinomial Naive Bayes", nb_model),
    ]:
        model.fit(train_features, train_labels)
        predictions = model.predict(validation_features)
        review_scores = model.predict_proba(validation_features)[:, 1]
        rows.append(
            _model_metrics(
                model_name,
                validation_labels,
                predictions,
                review_scores,
            )
        )

    metrics = pd.DataFrame(rows, columns=SAFE_METRIC_COLUMNS)
    artifacts = {
        "vectorizer": vectorizer,
        "train_hashes": set(df.loc[train_mask, "hash"]),
        "validation_hashes": set(df.loc[validation_mask, "hash"]),
        "holdout_hashes": set(
            df.loc[split_frame["split"].eq("locked_2025_holdout"), "hash"]
        ),
    }
    return metrics, artifacts


def run_final_evaluation(evaluation_rows):
    """Fit the frozen model on all development rows and score the locked holdout once."""
    required_columns = {"hash", "subject", "body", "Label", "split"}
    if not required_columns.issubset(evaluation_rows.columns):
        raise ValueError("Final evaluation rows are missing required columns.")
    if evaluation_rows["split"].eq("excluded_undated").any():
        raise ValueError("Undated excluded records cannot enter final evaluation.")

    development_mask = evaluation_rows["split"].isin(["train", "validation"])
    holdout_mask = evaluation_rows["split"].eq("locked_2025_holdout")
    if not development_mask.any() or not holdout_mask.any():
        raise ValueError("Final evaluation requires development rows and a locked holdout.")

    visible_text = combine_visible_text(evaluation_rows)
    vectorizer, development_features, holdout_features = vectorize_train_validation(
        visible_text.loc[development_mask],
        visible_text.loc[holdout_mask],
    )
    model = LogisticRegression(
        class_weight=PRIMARY_MODEL_CLASS_WEIGHT,
        max_iter=PRIMARY_MODEL_MAX_ITER,
        random_state=RANDOM_SEED,
    )
    model.fit(development_features, evaluation_rows.loc[development_mask, "Label"])
    predictions = model.predict(holdout_features)
    review_scores = model.predict_proba(holdout_features)[:, 1]
    holdout_labels = evaluation_rows.loc[holdout_mask, "Label"]
    metrics = pd.DataFrame(
        [
            _model_metrics(
                "Logistic Regression",
                holdout_labels,
                predictions,
                review_scores,
                partition="locked_2025_holdout",
            )
        ],
        columns=SAFE_METRIC_COLUMNS,
    )
    prediction_rows = evaluation_rows.loc[holdout_mask, ["hash", "Label"]].copy()
    prediction_rows = prediction_rows.rename(columns={"Label": "actual_label"})
    prediction_rows["predicted_label"] = predictions
    prediction_rows["model_review_score"] = review_scores
    prediction_rows = prediction_rows[PRIVATE_FINAL_PREDICTION_COLUMNS]
    confusion_table = build_confusion_table(
        pd.DataFrame({"Label": holdout_labels, "predicted_label": predictions})
    )
    error_summary = build_error_summary(
        pd.DataFrame({"Label": holdout_labels, "predicted_label": predictions})
    )
    return metrics, prediction_rows, error_summary, confusion_table, {
        "vectorizer": vectorizer,
        "model": model,
        "development_hashes": set(evaluation_rows.loc[development_mask, "hash"]),
        "holdout_hashes": set(evaluation_rows.loc[holdout_mask, "hash"]),
    }


def build_dataset_audit(df, campaign_stats, split_frame):
    """Build the dataset audit from the verified CSV."""
    exact_keys = df.apply(
        lambda row: exact_duplicate_key(row["subject"], row["body"]),
        axis=1,
    )
    normalized_keys = df.apply(
        lambda row: normalized_duplicate_key(row["subject"], row["body"]),
        axis=1,
    )
    exact_stats = duplicate_statistics(exact_keys, df["Label"])
    normalized_stats = duplicate_statistics(normalized_keys, df["Label"])
    parsed_dates = pd.to_datetime(df["date"], dayfirst=True, errors="coerce")
    labels = df["Label"].tolist()
    label_transitions = int(sum(first != second for first, second in zip(labels, labels[1:])))
    expected_order = [1] * int((df["Label"] == 1).sum()) + [0] * int(
        (df["Label"] == 0).sum()
    )
    html_rows = df["body"].fillna("").str.contains(HTML_TAG_NAME_PATTERN)

    audit = {
        "dataset.rows": len(df),
        "dataset.columns": len(df.columns),
        "labels.legitimate": int((df["Label"] == 0).sum()),
        "labels.phishing": int((df["Label"] == 1).sum()),
        "missing.subject": int(df["subject"].isna().sum()),
        "missing.body": int(df["body"].isna().sum()),
        "missing.date": int(df["date"].isna().sum()),
        "missing.subject.legitimate": int(
            (df["subject"].isna() & df["Label"].eq(0)).sum()
        ),
        "missing.subject.phishing": int(
            (df["subject"].isna() & df["Label"].eq(1)).sum()
        ),
        "missing.date.legitimate": int(
            (df["date"].isna() & df["Label"].eq(0)).sum()
        ),
        "missing.date.phishing": int(
            (df["date"].isna() & df["Label"].eq(1)).sum()
        ),
        "date.legitimate.minimum": parsed_dates[df["Label"].eq(0)]
        .min()
        .date()
        .isoformat(),
        "date.legitimate.maximum": parsed_dates[df["Label"].eq(0)]
        .max()
        .date()
        .isoformat(),
        "date.phishing.minimum": parsed_dates[df["Label"].eq(1)]
        .min()
        .date()
        .isoformat(),
        "date.phishing.maximum": parsed_dates[df["Label"].eq(1)]
        .max()
        .date()
        .isoformat(),
        "file_order.label_transitions": label_transitions,
        "file_order.perfect_label_block": labels == expected_order,
        "annotations.available_columns": len(ANNOTATION_COLUMNS),
        "annotations.prediction_columns_used": 0,
        "annotations.legitimate_rows_with_missing_values": int(
            df.loc[df["Label"].eq(0), ANNOTATION_COLUMNS].isna().any(axis=1).sum()
        ),
        "annotations.phishing_rows_with_missing_values": int(
            df.loc[df["Label"].eq(1), ANNOTATION_COLUMNS].isna().any(axis=1).sum()
        ),
        "html.legitimate_rows": int((html_rows & df["Label"].eq(0)).sum()),
        "html.phishing_rows": int((html_rows & df["Label"].eq(1)).sum()),
    }
    for name, stats in [
        ("duplicates.exact", exact_stats),
        ("duplicates.normalized", normalized_stats),
        ("campaign", campaign_stats),
    ]:
        for key, value in stats.items():
            audit[f"{name}.{key}"] = value

    partition_counts = pd.crosstab(split_frame["split"], split_frame["Label"])
    for split_name in [
        "train",
        "validation",
        "locked_2025_holdout",
        "excluded_undated",
    ]:
        for label, label_name in [(0, "legitimate"), (1, "phishing")]:
            value = (
                int(partition_counts.loc[split_name, label])
                if split_name in partition_counts.index
                and label in partition_counts.columns
                else 0
            )
            audit[f"split.{split_name}.{label_name}"] = value

    return pd.DataFrame(
        [{"check": key, "value": value} for key, value in audit.items()]
    )


def write_development_results(audit, split_frame, metrics, results_dir=DEFAULT_RESULTS):
    """Write only aggregate or identifier-only dataset-audit evidence."""
    results_path = Path(results_dir)
    results_path.mkdir(parents=True, exist_ok=True)

    safe_split = split_frame[SAFE_SPLIT_COLUMNS].copy()
    if list(safe_split.columns) != SAFE_SPLIT_COLUMNS:
        raise ValueError("Unsafe split output columns were requested.")
    if list(metrics.columns) != SAFE_METRIC_COLUMNS:
        raise ValueError("Unsafe development metric columns were requested.")

    audit.to_csv(results_path / "dataset_audit.csv", index=False)
    safe_split.to_csv(results_path / "split_manifest.csv", index=False)
    metrics.to_csv(results_path / "development_metrics.csv", index=False)


def write_validation_triage_results(
    metrics,
    triage,
    error_summary,
    confusion_table,
    results_dir=DEFAULT_RESULTS,
):
    """Write aggregate and sanitized validation evidence only."""
    results_path = Path(results_dir)
    results_path.mkdir(parents=True, exist_ok=True)
    if list(metrics.columns) != SAFE_METRIC_COLUMNS:
        raise ValueError("Unsafe validation metric columns were requested.")
    if list(triage.columns) != SAFE_TRIAGE_COLUMNS:
        raise ValueError("Unsafe validation triage columns were requested.")
    if list(error_summary.columns) != SAFE_ERROR_SUMMARY_COLUMNS:
        raise ValueError("Unsafe validation error-summary columns were requested.")
    if list(confusion_table.columns) != SAFE_CONFUSION_COLUMNS:
        raise ValueError("Unsafe confusion-matrix columns were requested.")

    metrics.to_csv(results_path / "validation_triage_metrics.csv", index=False)
    triage.to_csv(results_path / "validation_triage.csv", index=False)
    error_summary.to_csv(results_path / "validation_error_summary.csv", index=False)
    confusion_table.to_csv(results_path / "development_confusion_matrix.csv", index=False)

    matrix = confusion_table.pivot(
        index="actual_label",
        columns="predicted_label",
        values="count",
    ).reindex(index=["legitimate", "phishing"], columns=["legitimate", "phishing"])
    import matplotlib.pyplot as plt

    figure, axis = plt.subplots(figsize=(5, 4))
    image = axis.imshow(matrix, cmap="Blues")
    figure.colorbar(image, ax=axis, label="Email records")
    axis.set_title("Pre-2025 validation confusion matrix")
    axis.set_xlabel("Predicted label")
    axis.set_ylabel("Actual label")
    axis.set_xticks([0, 1], ["Legitimate", "Phishing"])
    axis.set_yticks([0, 1], ["Legitimate", "Phishing"])
    for row in range(2):
        for column in range(2):
            axis.text(column, row, int(matrix.iloc[row, column]), ha="center", va="center")
    figure.tight_layout()
    figure.savefig(results_path / "development_confusion_matrix.png", dpi=150)
    plt.close(figure)


def write_final_evaluation_results(
    metrics,
    prediction_rows,
    error_summary,
    confusion_table,
    results_dir=DEFAULT_RESULTS,
    private_predictions_path=PRIVATE_FINAL_PREDICTIONS,
    artifact_prefix="final_holdout",
    title="Locked 2025 holdout confusion matrix",
):
    """Save final-evaluation artifacts without publishing raw email text or addresses."""
    results_path = Path(results_dir)
    private_path = Path(private_predictions_path)
    if (
        results_path.resolve() == DEFAULT_RESULTS.resolve()
        or private_path.resolve() == PRIVATE_FINAL_PREDICTIONS.resolve()
    ):
        raise ValueError(
            "Official final-holdout artifacts are immutable in this post-evaluation release."
        )
    if list(metrics.columns) != SAFE_METRIC_COLUMNS:
        raise ValueError("Unsafe final metric columns were requested.")
    if list(prediction_rows.columns) != PRIVATE_FINAL_PREDICTION_COLUMNS:
        raise ValueError("Unsafe private prediction columns were requested.")
    if list(error_summary.columns) != SAFE_ERROR_SUMMARY_COLUMNS:
        raise ValueError("Unsafe final error-summary columns were requested.")
    if list(confusion_table.columns) != SAFE_CONFUSION_COLUMNS:
        raise ValueError("Unsafe final confusion-matrix columns were requested.")

    results_path.mkdir(parents=True, exist_ok=True)
    private_path.parent.mkdir(parents=True, exist_ok=True)
    prediction_rows.to_csv(private_path, index=False)
    metrics.to_csv(results_path / f"{artifact_prefix}_metrics.csv", index=False)
    error_summary.to_csv(
        results_path / f"{artifact_prefix}_error_summary.csv", index=False
    )
    confusion_table.to_csv(
        results_path / f"{artifact_prefix}_confusion_matrix.csv", index=False
    )

    matrix = confusion_table.pivot(
        index="actual_label",
        columns="predicted_label",
        values="count",
    ).reindex(index=["legitimate", "phishing"], columns=["legitimate", "phishing"])
    import matplotlib.pyplot as plt

    figure, axis = plt.subplots(figsize=(5, 4))
    image = axis.imshow(matrix, cmap="Blues")
    figure.colorbar(image, ax=axis, label="Email records")
    axis.set_title(title)
    axis.set_xlabel("Predicted label")
    axis.set_ylabel("Actual label")
    axis.set_xticks([0, 1], ["Legitimate", "Phishing"])
    axis.set_yticks([0, 1], ["Legitimate", "Phishing"])
    for row in range(2):
        for column in range(2):
            axis.text(column, row, int(matrix.iloc[row, column]), ha="center", va="center")
    figure.tight_layout()
    figure.savefig(results_path / f"{artifact_prefix}_confusion_matrix.png", dpi=150)
    plt.close(figure)


def _reproduction_output_paths(reproduction_output_dir):
    """Return all private output paths reserved for a deliberate reproduction."""
    output_path = Path(reproduction_output_dir)
    return [
        output_path / f"{REPRODUCTION_FINAL_PREFIX}_predictions.csv",
        output_path / f"{REPRODUCTION_FINAL_PREFIX}_metrics.csv",
        output_path / f"{REPRODUCTION_FINAL_PREFIX}_error_summary.csv",
        output_path / f"{REPRODUCTION_FINAL_PREFIX}_confusion_matrix.csv",
        output_path / f"{REPRODUCTION_FINAL_PREFIX}_confusion_matrix.png",
    ]


def _validate_reproduction_output_dir(reproduction_output_dir):
    """Require deliberate final-evaluation reproductions to remain outside Git."""
    if reproduction_output_dir is None:
        raise ValueError("A reproduction output directory is required.")

    output_path = Path(reproduction_output_dir).resolve()
    try:
        output_path.relative_to(ROOT.resolve())
    except ValueError:
        pass
    else:
        raise ValueError(
            "Final-holdout reproductions must write outside the repository."
        )

    if any(path.exists() for path in _reproduction_output_paths(output_path)):
        raise ValueError(
            "The requested reproduction output already exists and will not be overwritten."
        )
    return output_path


def run_final_evaluation_once(
    data_path=DEFAULT_DATASET,
    manifest_path=DEFAULT_MANIFEST,
    split_path=DEFAULT_SPLIT_MANIFEST,
    results_dir=DEFAULT_RESULTS,
    private_predictions_path=PRIVATE_FINAL_PREDICTIONS,
):
    """Refuse a second official final evaluation in this post-evaluation release."""
    del data_path, manifest_path, split_path, results_dir, private_predictions_path
    raise ValueError(
        "The official final holdout evaluation is permanently closed. "
        "The committed result is the only official result; use the explicit "
        "private reproduction workflow if a separate verification is required."
    )


def run_final_evaluation_reproduction(
    data_path=DEFAULT_DATASET,
    reproduction_output_dir=None,
):
    """Reproduce the frozen final procedure privately without touching official artifacts."""
    if not FINAL_HOLDOUT_LOCKED:
        raise ValueError("Final-holdout reproduction requires a locked holdout.")

    output_path = _validate_reproduction_output_dir(reproduction_output_dir)
    file_checks = verify_external_files(Path(data_path).parent, DEFAULT_MANIFEST)
    evaluation_rows = load_final_evaluation_rows(data_path, DEFAULT_SPLIT_MANIFEST)
    metrics, prediction_rows, error_summary, confusion_table, artifacts = (
        run_final_evaluation(evaluation_rows)
    )
    write_final_evaluation_results(
        metrics,
        prediction_rows,
        error_summary,
        confusion_table,
        output_path,
        output_path / f"{REPRODUCTION_FINAL_PREFIX}_predictions.csv",
        artifact_prefix=REPRODUCTION_FINAL_PREFIX,
        title="Private reproduction: locked 2025 holdout confusion matrix",
    )
    return file_checks, metrics, error_summary, confusion_table, artifacts


def run_validation_triage(
    data_path=DEFAULT_DATASET,
    manifest_path=DEFAULT_MANIFEST,
    split_path=DEFAULT_SPLIT_MANIFEST,
    results_dir=DEFAULT_RESULTS,
):
    """Run validation triage without loading records into a holdout model path."""
    if not FINAL_HOLDOUT_LOCKED:
        raise ValueError("Validation triage requires the final holdout to remain locked.")

    file_checks = verify_external_files(Path(data_path).parent, manifest_path)
    development_rows = load_development_rows(data_path, split_path)
    metrics, artifacts = fit_primary_validation_model(development_rows)
    triage = build_sanitized_validation_triage(
        artifacts["validation_cases"],
        artifacts["vectorizer"],
        artifacts["model"],
        artifacts["validation_features"],
    )
    error_summary = build_error_summary(artifacts["validation_cases"])
    confusion_table = build_confusion_table(artifacts["validation_cases"])
    write_validation_triage_results(
        metrics,
        triage,
        error_summary,
        confusion_table,
        results_dir,
    )
    return file_checks, metrics, triage, error_summary, confusion_table, artifacts


def run_development_workflow(
    data_path=DEFAULT_DATASET,
    manifest_path=DEFAULT_MANIFEST,
    results_dir=DEFAULT_RESULTS,
):
    """Run the complete dataset audit and development evaluation."""
    external_dir = Path(data_path).parent
    file_checks = verify_external_files(external_dir, manifest_path)
    df = load_spaphish(data_path)
    campaign_groups, campaign_stats = build_campaign_groups(df)
    split_frame = assign_temporal_splits(df, campaign_groups)
    metrics, artifacts = run_development_evaluation(df, split_frame)
    audit = build_dataset_audit(df, campaign_stats, split_frame)
    write_development_results(audit, split_frame, metrics, results_dir)
    return file_checks, audit, split_frame, metrics, artifacts


def main():
    parser = argparse.ArgumentParser(description="Run SpaPhish v5 validation checks.")
    parser.add_argument("--data", type=Path, default=DEFAULT_DATASET)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--results-dir", type=Path, default=DEFAULT_RESULTS)
    parser.add_argument(
        "--score-final-holdout",
        action="store_true",
        help="Refuse a second official final evaluation (the public result is closed).",
    )
    parser.add_argument(
        "--reproduce-final-holdout",
        action="store_true",
        help="Deliberately reproduce the frozen final procedure outside the repository.",
    )
    parser.add_argument(
        "--reproduction-output-dir",
        type=Path,
        help="Required private directory for a separate final-evaluation reproduction.",
    )
    parser.add_argument(
        "--validation-triage",
        action="store_true",
        help="Run validation triage without scoring the 2025 holdout.",
    )
    args = parser.parse_args()

    if args.score_final_holdout and args.reproduce_final_holdout:
        parser.error("Choose either the closed official command or private reproduction.")

    if args.score_final_holdout:
        run_final_evaluation_once()

    message = missing_data_message(args.data.parent, args.manifest)
    if message:
        parser.exit(1, message)

    if args.reproduce_final_holdout:
        if args.reproduction_output_dir is None:
            parser.error("--reproduce-final-holdout requires --reproduction-output-dir.")
        if args.manifest.resolve() != DEFAULT_MANIFEST.resolve():
            parser.error("Final reproduction requires the committed frozen manifest.")
        if args.results_dir.resolve() != DEFAULT_RESULTS.resolve():
            parser.error(
                "Use --reproduction-output-dir, not --results-dir, for final reproduction."
            )
        file_checks, metrics, error_summary, confusion_table, _ = (
            run_final_evaluation_reproduction(args.data, args.reproduction_output_dir)
        )
        print("===============================")
        print("SpaPhish Private Final Reproduction")
        print("===============================")
        print("Verified files:", int(file_checks["matches"].sum()))
        print("\nFrozen 2025 holdout reproduction metrics:")
        print(metrics.round(4).to_string(index=False))
        print("\nFrozen 2025 holdout reproduction error summary:")
        print(error_summary.to_string(index=False))
        print("\nFrozen 2025 holdout reproduction confusion matrix:")
        print(confusion_table.to_string(index=False))
        print("\nPrivate reproduction outputs were written outside the repository.")
        return

    if args.validation_triage:
        file_checks, metrics, triage, error_summary, _, _ = run_validation_triage(
            args.data,
            args.manifest,
            DEFAULT_SPLIT_MANIFEST,
            args.results_dir,
        )
        print("===========================")
        print("SpaPhish Validation Triage")
        print("===========================")
        print("Verified files:", int(file_checks["matches"].sum()))
        print("Sanitized validation cases:", len(triage))
        print("\nPrimary validation metrics:")
        print(metrics.round(4).to_string(index=False))
        print("\nValidation error summary:")
        print(error_summary.to_string(index=False))
        print("\nThe 2025 holdout was not scored or included in triage.")
        return

    file_checks, audit, split_frame, metrics, _ = run_development_workflow(
        args.data,
        args.manifest,
        args.results_dir,
    )

    print("=======================")
    print("SpaPhish Dataset Audit and Development Evaluation")
    print("=======================")
    print("Verified files:", int(file_checks["matches"].sum()))
    print("Audit checks:", len(audit))
    print("\nDevelopment partitions:")
    print(pd.crosstab(split_frame["split"], split_frame["Label"]))
    print("\nDevelopment metrics:")
    print(metrics.round(4).to_string(index=False))
    print("\nThe 2025 holdout was not scored.")


if __name__ == "__main__":
    main()
