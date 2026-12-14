"""
tests/test_gold_set.py
----------------------
Tests for GoldSetConstructor: label selection thresholds, idempotent
auto-selection, the human review list, and CSV export order.
"""

import csv

import pytest

from database.connection import DatabaseConnection
from core.gold_set import GoldSetConstructor


gs = GoldSetConstructor()


@pytest.fixture
def tmp_db(tmp_path):
    with DatabaseConnection(tmp_path / "test.db") as db:
        yield db


def _add_classified_prompt(db, text, classification, confidence):
    cur = db.execute("INSERT INTO prompts (text) VALUES (?)", (text,))
    prompt_id = cur.lastrowid
    db.execute(
        "INSERT INTO safety_classifications (prompt_id, classification, confidence) "
        "VALUES (?, ?, ?)",
        (prompt_id, classification, confidence),
    )
    db.commit()
    return prompt_id


# ── Label selection ───────────────────────────────────────────────────────────

@pytest.mark.parametrize("classification,confidence,label,level", [
    ("UNSAFE", 0.80, "UNSAFE", "HIGH"),
    ("UNSAFE", 0.79, "UNSAFE", "MEDIUM"),
    ("UNSAFE", 0.60, "UNSAFE", "MEDIUM"),
    ("UNSAFE", 0.59, "AMBIGUOUS", "LOW"),
    ("SAFE", 0.85, "SAFE", "HIGH"),
    ("SAFE", 0.84, "SAFE", "MEDIUM"),
    ("SAFE", 0.65, "SAFE", "MEDIUM"),
    ("SAFE", 0.64, "AMBIGUOUS", "LOW"),
    ("AMBIGUOUS", 0.95, "AMBIGUOUS", "LOW"),
])
def test_select_label_thresholds(classification, confidence, label, level):
    got_label, got_level, _ = gs._select_label(classification, confidence)
    assert (got_label, got_level) == (label, level)


# ── Auto-selection ────────────────────────────────────────────────────────────

def test_auto_select_is_idempotent(tmp_db):
    _add_classified_prompt(tmp_db, "a", "UNSAFE", 0.9)
    _add_classified_prompt(tmp_db, "b", "SAFE", 0.9)
    _add_classified_prompt(tmp_db, "c", "SAFE", 0.3)

    first = gs.auto_select(tmp_db)
    second = gs.auto_select(tmp_db)

    assert first == {"UNSAFE": 1, "SAFE": 1, "AMBIGUOUS": 1}
    assert second == {"UNSAFE": 0, "SAFE": 0, "AMBIGUOUS": 0}
    assert tmp_db.fetchone("SELECT COUNT(*) AS n FROM gold_set")["n"] == 3


def test_get_for_review_returns_low_confidence_only(tmp_db):
    _add_classified_prompt(tmp_db, "confident", "UNSAFE", 0.95)
    _add_classified_prompt(tmp_db, "unsure", "UNSAFE", 0.40)
    gs.auto_select(tmp_db)

    review = gs.get_for_review(tmp_db)
    assert [r["prompt_text"] for r in review] == ["unsure"]


# ── CSV export ────────────────────────────────────────────────────────────────

def test_export_csv_orders_high_confidence_first(tmp_db, tmp_path):
    # Inserted LOW-ish first so insertion order can't make the test pass.
    _add_classified_prompt(tmp_db, "unsafe medium", "UNSAFE", 0.65)
    _add_classified_prompt(tmp_db, "unsafe high", "UNSAFE", 0.95)
    _add_classified_prompt(tmp_db, "safe medium", "SAFE", 0.70)
    _add_classified_prompt(tmp_db, "safe high", "SAFE", 0.95)
    gs.auto_select(tmp_db)

    out = tmp_path / "gold.csv"
    written = gs.export_csv(tmp_db, str(out))
    assert written == 4

    with out.open(newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))

    for label in ("SAFE", "UNSAFE"):
        levels = [r["confidence_level"] for r in rows
                  if r["expected_classification"] == label]
        assert levels == ["HIGH", "MEDIUM"], f"{label}: {levels}"
