"""In-memory SQLite FTS5 operations for document CRUD, metadata updates, and search."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Sequence

from vaultdesk.domain import sanitize_fts5_query
from vaultdesk.store.records import DocumentRecord, SearchHit, row_to_document


def find_document_id_by_sha256(conn: sqlite3.Connection, sha256_hex: str) -> int | None:
    """Return the document ID matching sha256_hex, or None if not found."""
    row = conn.execute("SELECT id FROM documents WHERE sha256 = ?", (sha256_hex,)).fetchone()
    return int(row["id"]) if row is not None else None


def insert_document_rows(
    conn: sqlite3.Connection,
    *,
    sha256_hex: str,
    blob_id: str,
    safe_filename: str,
    mime_type: str,
    size_bytes: int,
    extracted_text: str,
    norm_tags: tuple[str, ...],
    amount_cents: int | None,
    norm_currency: str | None,
    validated_deadlines: Sequence[tuple[str, str, str, str]],
    created_at: str,
) -> int:
    """Insert a document, its FTS5 entry, and extracted deadlines in one transaction."""
    tags_json = json.dumps(list(norm_tags), ensure_ascii=False)
    tags_fts = " ".join(norm_tags)

    with conn:
        cursor = conn.execute(
            """
            INSERT INTO documents (
                sha256, blob_id, filename, mime_type, size_bytes,
                extracted_text, tags_json, amount_cents, currency, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                sha256_hex,
                blob_id,
                safe_filename,
                mime_type,
                size_bytes,
                extracted_text,
                tags_json,
                amount_cents,
                norm_currency,
                created_at,
            ),
        )
        doc_id = cursor.lastrowid
        assert doc_id is not None

        conn.execute(
            """
            INSERT INTO documents_fts (doc_id, filename, tags, extracted_text)
            VALUES (?, ?, ?, ?)
            """,
            (doc_id, safe_filename, tags_fts, extracted_text),
        )

        for due_date, label, kind, source_excerpt in validated_deadlines:
            conn.execute(
                """
                INSERT INTO deadlines (
                    doc_id, due_date, label, kind, status, source_excerpt, created_at
                ) VALUES (?, ?, ?, ?, 'open', ?, ?)
                """,
                (doc_id, due_date, label, kind, source_excerpt, created_at),
            )
    return doc_id


def fetch_document(conn: sqlite3.Connection, doc_id: int) -> DocumentRecord | None:
    """Fetch a single document record by ID."""
    row = conn.execute(
        """
        SELECT id, sha256, blob_id, filename, mime_type, size_bytes,
               extracted_text, tags_json, amount_cents, currency, created_at
        FROM documents
        WHERE id = ?
        """,
        (doc_id,),
    ).fetchone()
    return row_to_document(row) if row is not None else None


def query_documents(
    conn: sqlite3.Connection,
    *,
    tag: str | None = None,
    limit: int = 100,
) -> list[DocumentRecord]:
    """List stored documents, optionally filtered by an exact tag."""
    if tag is not None and tag.strip():
        rows = conn.execute(
            """
            SELECT id, sha256, blob_id, filename, mime_type, size_bytes,
                   extracted_text, tags_json, amount_cents, currency, created_at
            FROM documents
            WHERE EXISTS (
                SELECT 1 FROM json_each(documents.tags_json) WHERE json_each.value = ?
            )
            ORDER BY created_at DESC, id DESC
            LIMIT ?
            """,
            (tag.strip(), limit),
        ).fetchall()
    else:
        rows = conn.execute(
            """
            SELECT id, sha256, blob_id, filename, mime_type, size_bytes,
                   extracted_text, tags_json, amount_cents, currency, created_at
            FROM documents
            ORDER BY created_at DESC, id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [row_to_document(row) for row in rows]


def search_documents_fts(
    conn: sqlite3.Connection,
    query: str,
    *,
    tag: str | None = None,
    limit: int = 50,
) -> list[SearchHit]:
    """Search documents with FTS5 using sanitized query tokens and BM25 ranking."""
    sanitized = sanitize_fts5_query(query)
    if not sanitized:
        return []

    try:
        if tag is not None and tag.strip():
            rows = conn.execute(
                """
                SELECT
                    d.id, d.sha256, d.blob_id, d.filename, d.mime_type, d.size_bytes,
                    d.extracted_text, d.tags_json, d.amount_cents, d.currency, d.created_at,
                    bm25(documents_fts) AS rank_score,
                    snippet(documents_fts, 3, '[', ']', '...', 16) AS match_snippet
                FROM documents_fts
                JOIN documents d ON d.id = documents_fts.doc_id
                WHERE documents_fts MATCH ?
                  AND EXISTS (SELECT 1 FROM json_each(d.tags_json) WHERE json_each.value = ?)
                ORDER BY rank_score ASC, d.id DESC
                LIMIT ?
                """,
                (sanitized, tag.strip(), limit),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT
                    d.id, d.sha256, d.blob_id, d.filename, d.mime_type, d.size_bytes,
                    d.extracted_text, d.tags_json, d.amount_cents, d.currency, d.created_at,
                    bm25(documents_fts) AS rank_score,
                    snippet(documents_fts, 3, '[', ']', '...', 16) AS match_snippet
                FROM documents_fts
                JOIN documents d ON d.id = documents_fts.doc_id
                WHERE documents_fts MATCH ?
                ORDER BY rank_score ASC, d.id DESC
                LIMIT ?
                """,
                (sanitized, limit),
            ).fetchall()
    except sqlite3.OperationalError:
        return []

    return [
        SearchHit(
            document=row_to_document(row),
            score=float(row["rank_score"]),
            snippet=str(row["match_snippet"] or ""),
        )
        for row in rows
    ]


def delete_document_rows(conn: sqlite3.Connection, doc_id: int, blob_id: str) -> bool:
    """Delete a document and its FTS5 entry; return True if blob_id is still referenced."""
    with conn:
        conn.execute("DELETE FROM documents_fts WHERE doc_id = ?", (doc_id,))
        conn.execute("DELETE FROM documents WHERE id = ?", (doc_id,))
    still_referenced = conn.execute(
        "SELECT 1 FROM documents WHERE blob_id = ? LIMIT 1",
        (blob_id,),
    ).fetchone()
    return still_referenced is not None


def update_document_rows(
    conn: sqlite3.Connection,
    *,
    doc_id: int,
    new_filename: str,
    new_tags: tuple[str, ...],
    new_amount_cents: int | None,
    new_currency: str | None,
    extracted_text: str,
) -> None:
    """Update a document row and atomically re-index its FTS5 entry."""
    tags_json = json.dumps(list(new_tags), ensure_ascii=False)
    tags_fts = " ".join(new_tags)
    with conn:
        conn.execute(
            """
            UPDATE documents
            SET filename = ?, tags_json = ?, amount_cents = ?, currency = ?
            WHERE id = ?
            """,
            (new_filename, tags_json, new_amount_cents, new_currency, doc_id),
        )
        conn.execute("DELETE FROM documents_fts WHERE doc_id = ?", (doc_id,))
        conn.execute(
            """
            INSERT INTO documents_fts (doc_id, filename, tags, extracted_text)
            VALUES (?, ?, ?, ?)
            """,
            (doc_id, new_filename, tags_fts, extracted_text),
        )
