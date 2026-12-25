"""In-memory SQLite operations for ledger entries, deadlines, overview stats, and exports."""

from __future__ import annotations

import csv
import io
import sqlite3
from collections.abc import Mapping, Sequence
from datetime import UTC, date, datetime

from vaultdesk.domain import (
    IcsDeadlineInput,
    classify_deadline,
    neutralize_csv_cell,
    render_deadlines_ics,
)
from vaultdesk.store.audit import utc_now_iso
from vaultdesk.store.records import (
    DeadlineRecord,
    LedgerCategorySummary,
    LedgerRecord,
    prepare_ledger_item,
    row_to_deadline,
    row_to_ledger,
)
from vaultdesk.store.schema import (
    ledger_idempotency_key,
    normalize_currency,
    validate_amount_cents,
    validate_iso_date,
)


def insert_ledger_entry(
    conn: sqlite3.Connection,
    entry_date: str,
    payee: str,
    amount_cents: int,
    currency: str,
    *,
    category: str = "uncategorized",
    memo: str = "",
    doc_id: int | None = None,
    external_ref: str = "",
) -> tuple[LedgerRecord, bool]:
    """Idempotently insert a single integer-cent ledger entry into SQLite."""
    validated_cents = validate_amount_cents(amount_cents)
    iso_date = validate_iso_date(entry_date, "entry_date")
    norm_currency = normalize_currency(currency)

    idempotency_key = ledger_idempotency_key(
        iso_date,
        validated_cents,
        norm_currency,
        payee,
        external_ref,
    )

    existing = conn.execute(
        """
        SELECT id, idempotency_key, doc_id, entry_date, payee,
               amount_cents, currency, category, memo, created_at
        FROM ledger_entries
        WHERE idempotency_key = ?
        """,
        (idempotency_key,),
    ).fetchone()
    if existing is not None:
        return row_to_ledger(existing), False

    created_at = utc_now_iso()
    with conn:
        cursor = conn.execute(
            """
            INSERT INTO ledger_entries (
                idempotency_key, doc_id, entry_date, payee,
                amount_cents, currency, category, memo, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                idempotency_key,
                doc_id,
                iso_date,
                payee,
                validated_cents,
                norm_currency,
                category,
                memo,
                created_at,
            ),
        )
        entry_id = cursor.lastrowid
        assert entry_id is not None

    row = conn.execute(
        """
        SELECT id, idempotency_key, doc_id, entry_date, payee,
               amount_cents, currency, category, memo, created_at
        FROM ledger_entries
        WHERE id = ?
        """,
        (entry_id,),
    ).fetchone()
    assert row is not None
    return row_to_ledger(row), True


def insert_ledger_entries_batch(
    conn: sqlite3.Connection,
    entries: Sequence[Mapping[str, object]],
) -> tuple[int, int]:
    """Idempotently insert a batch of ledger entries in a single transaction."""
    prepared = [prepare_ledger_item(item) for item in entries]
    if not prepared:
        return 0, 0

    added_count = 0
    skipped_count = 0
    created_at = utc_now_iso()
    with conn:
        for item in prepared:
            cursor = conn.execute(
                """
                INSERT INTO ledger_entries (
                    idempotency_key, doc_id, entry_date, payee,
                    amount_cents, currency, category, memo, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(idempotency_key) DO NOTHING
                """,
                (
                    item.idempotency_key,
                    item.doc_id,
                    item.entry_date,
                    item.payee,
                    item.amount_cents,
                    item.currency,
                    item.category,
                    item.memo,
                    created_at,
                ),
            )
            if cursor.rowcount == 1:
                added_count += 1
            else:
                skipped_count += 1
    return added_count, skipped_count


def query_ledger(
    conn: sqlite3.Connection,
    *,
    currency: str | None = None,
    limit: int = 200,
) -> list[LedgerRecord]:
    """Query ledger entries ordered by entry date descending."""
    if currency is not None and currency.strip():
        rows = conn.execute(
            """
            SELECT id, idempotency_key, doc_id, entry_date, payee,
                   amount_cents, currency, category, memo, created_at
            FROM ledger_entries
            WHERE currency = ?
            ORDER BY entry_date DESC, id DESC
            LIMIT ?
            """,
            (currency.strip().upper(), limit),
        ).fetchall()
    else:
        rows = conn.execute(
            """
            SELECT id, idempotency_key, doc_id, entry_date, payee,
                   amount_cents, currency, category, memo, created_at
            FROM ledger_entries
            ORDER BY entry_date DESC, id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [row_to_ledger(row) for row in rows]


def compute_ledger_summary(conn: sqlite3.Connection) -> dict[str, int]:
    """Compute exact integer-cent totals grouped by currency using arbitrary-precision sums."""
    rows = conn.execute(
        """
        SELECT currency, amount_cents
        FROM ledger_entries
        ORDER BY currency ASC
        """
    ).fetchall()
    totals: dict[str, int] = {}
    for row in rows:
        cur = str(row["currency"])
        totals[cur] = totals.get(cur, 0) + int(row["amount_cents"])
    return totals


def compute_ledger_category_summary(
    conn: sqlite3.Connection,
    *,
    currency: str | None = None,
) -> list[LedgerCategorySummary]:
    """Compute exact cent-accurate income/expense totals grouped by (currency, category)."""
    if currency is not None and currency.strip():
        rows = conn.execute(
            """
            SELECT currency, category, amount_cents
            FROM ledger_entries
            WHERE currency = ?
            """,
            (currency.strip().upper(),),
        ).fetchall()
    else:
        rows = conn.execute(
            """
            SELECT currency, category, amount_cents
            FROM ledger_entries
            """
        ).fetchall()

    buckets: dict[tuple[str, str], list[int]] = {}
    for row in rows:
        cur = str(row["currency"])
        cat = str(row["category"]).strip() or "uncategorized"
        amt = int(row["amount_cents"])
        bucket = buckets.setdefault((cur, cat), [0, 0, 0])
        if amt >= 0:
            bucket[0] += amt
        else:
            bucket[1] += -amt
        bucket[2] += 1

    summaries = [
        LedgerCategorySummary(
            currency=cur,
            category=cat,
            income_cents=income,
            expenses_cents=expenses,
            net_cents=income - expenses,
            entry_count=count,
        )
        for (cur, cat), (income, expenses, count) in buckets.items()
    ]
    summaries.sort(key=lambda s: (s.currency, -s.expenses_cents, -s.income_cents, s.category))
    return summaries


def query_overview_stats(
    conn: sqlite3.Connection,
    *,
    generation: int,
    today: date | None = None,
) -> dict[str, object]:
    """Return lightweight dashboard counts and totals without scanning extracted_text."""
    ref_today = today if today is not None else datetime.now(UTC).date()
    doc_count_row = conn.execute("SELECT COUNT(*) AS cnt FROM documents").fetchone()
    document_count = int(doc_count_row["cnt"]) if doc_count_row is not None else 0

    deadline_rows = conn.execute("SELECT due_date FROM deadlines WHERE status != 'done'").fetchall()
    open_deadlines = len(deadline_rows)
    overdue_deadlines = 0
    due_soon_deadlines = 0
    for row in deadline_rows:
        urgency = classify_deadline(date.fromisoformat(str(row["due_date"])), ref_today)
        if urgency == "overdue":
            overdue_deadlines += 1
        elif urgency == "due_soon":
            due_soon_deadlines += 1

    tag_rows = conn.execute(
        """
        SELECT DISTINCT json_each.value AS tag
        FROM documents, json_each(documents.tags_json)
        ORDER BY tag ASC
        """
    ).fetchall()
    tags = [str(row["tag"]) for row in tag_rows if str(row["tag"])]

    return {
        "document_count": document_count,
        "open_deadlines": open_deadlines,
        "overdue_deadlines": overdue_deadlines,
        "due_soon_deadlines": due_soon_deadlines,
        "ledger_totals": compute_ledger_summary(conn),
        "tags": tags,
        "generation": generation,
    }


def query_deadlines(
    conn: sqlite3.Connection,
    *,
    include_done: bool = False,
    today: date | None = None,
) -> list[DeadlineRecord]:
    """Query deadlines with deterministic urgency classification."""
    ref_today = today if today is not None else datetime.now(UTC).date()
    if include_done:
        rows = conn.execute(
            """
            SELECT id, doc_id, due_date, label, kind, status, source_excerpt, created_at
            FROM deadlines
            ORDER BY due_date ASC, id ASC
            """
        ).fetchall()
    else:
        rows = conn.execute(
            """
            SELECT id, doc_id, due_date, label, kind, status, source_excerpt, created_at
            FROM deadlines
            WHERE status != 'done'
            ORDER BY due_date ASC, id ASC
            """
        ).fetchall()

    results: list[DeadlineRecord] = []
    for row in rows:
        urgency = classify_deadline(date.fromisoformat(str(row["due_date"])), ref_today)
        results.append(row_to_deadline(row, urgency))
    return results


def build_deadlines_ics(conn: sqlite3.Connection, *, include_done: bool = False) -> str:
    """Export deadlines as an RFC 5545 VCALENDAR string with CRLF line endings."""
    deadlines = query_deadlines(conn, include_done=include_done)
    items = [
        IcsDeadlineInput(
            deadline_id=d.id,
            due_date=d.due_date,
            label=d.label,
            kind=d.kind,
            urgency=d.urgency,
            source_excerpt=d.source_excerpt,
            created_at=d.created_at,
        )
        for d in deadlines
    ]
    return render_deadlines_ics(items)


def build_ledger_csv(conn: sqlite3.Connection) -> str:
    """Export ledger entries to CSV with formula neutralization on every text cell."""
    entries = query_ledger(conn, limit=1_000_000)
    buf = io.StringIO(newline="")
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(
        [
            "id",
            "entry_date",
            "payee",
            "amount_cents",
            "currency",
            "category",
            "memo",
            "doc_id",
            "created_at",
        ]
    )
    for rec in entries:
        writer.writerow(
            [
                rec.id,
                neutralize_csv_cell(rec.entry_date),
                neutralize_csv_cell(rec.payee),
                rec.amount_cents,
                neutralize_csv_cell(rec.currency),
                neutralize_csv_cell(rec.category),
                neutralize_csv_cell(rec.memo),
                "" if rec.doc_id is None else rec.doc_id,
                neutralize_csv_cell(rec.created_at),
            ]
        )
    return buf.getvalue()
