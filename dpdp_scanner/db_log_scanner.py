"""Database (SQLite) and log file scanner for PII inventory, leaks, and retention checks."""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path

from .code_scanner import SKIP_DIRS
from .models import DatabaseTableSummary, LeakFinding, PIIFinding, PIIType, Severity
from .pii_detector import classify_field_name, detect_pii_in_text, severity_for

DB_EXTENSIONS = {".db", ".sqlite", ".sqlite3"}
LOG_EXTENSIONS = {".log", ".jsonl"}

_RETENTION_COL_NAMES = {"expires_at", "retain_until", "retention_until", "purge_at", "ttl", "expiry_date"}
_DELETE_FLAG_NAMES = {"is_deleted", "deleted_at", "deleted", "account_status", "status"}


def scan_sqlite_databases(
    root_dir: Path, sample_limit: int = 100
) -> tuple[int, list[PIIFinding], list[DatabaseTableSummary], list[str]]:
    """Inspect SQLite databases for PII columns, unmasked sensitive values, and retention gaps."""
    db_count = 0
    findings: list[PIIFinding] = []
    summaries: list[DatabaseTableSummary] = []
    orphan_deleted_notes: list[str] = []

    for dirpath, dirnames, filenames in os.walk(root_dir):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath.suffix.lower() not in DB_EXTENSIONS:
                continue
            rel_path = str(fpath.relative_to(root_dir)).replace("\\", "/")
            try:
                conn = sqlite3.connect(f"file:{fpath}?mode=ro", uri=True)
            except sqlite3.Error:
                continue

            db_count += 1
            try:
                cur = conn.cursor()
                tables = [
                    r[0]
                    for r in cur.execute(
                        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
                    ).fetchall()
                ]
                for table in tables:
                    cols_info = cur.execute(f'PRAGMA table_info("{table}")').fetchall()
                    col_names = [c[1] for c in cols_info]
                    row_count = cur.execute(f'SELECT COUNT(*) FROM "{table}"').fetchone()[0]

                    has_retention = any(c.lower() in _RETENTION_COL_NAMES for c in col_names)
                    has_delete_flag = any(c.lower() in _DELETE_FLAG_NAMES for c in col_names)

                    pii_cols: dict[str, set[PIIType]] = {}
                    for col in col_names:
                        inferred = classify_field_name(col)
                        if inferred:
                            pii_cols[col] = set(inferred)

                    unmasked_rows = 0
                    rows = cur.execute(f'SELECT * FROM "{table}" LIMIT {int(sample_limit)}').fetchall()
                    for r_idx, row in enumerate(rows, start=1):
                        row_has_unmasked = False
                        for c_idx, val in enumerate(row):
                            if val is None:
                                continue
                            col_name = col_names[c_idx]
                            text_val = str(val)
                            detected = detect_pii_in_text(text_val, field_hint=col_name)
                            for det in detected:
                                pii_cols.setdefault(col_name, set()).add(det.pii_type)
                                if not det.is_masked and det.pii_type in (PIIType.AADHAAR, PIIType.PAN, PIIType.BANK_CARD):
                                    row_has_unmasked = True
                                if r_idx <= 5:  # Avoid flooding findings; summarize per column
                                    findings.append(
                                        PIIFinding(
                                            id=f"PII-DB-{abs(hash(rel_path + table + col_name)) % 10000}-{r_idx}",
                                            pii_type=det.pii_type,
                                            source_kind="database",
                                            location=f"{rel_path}::{table}.{col_name}",
                                            matched_preview=det.masked_preview,
                                            confidence=det.confidence,
                                            validated=det.validated,
                                            validation_method=det.validation_method,
                                            severity=det.severity,
                                            is_masked=det.is_masked,
                                            context=f"DB row sample in {table}.{col_name}",
                                        )
                                    )
                        if row_has_unmasked:
                            unmasked_rows += 1

                    # Check if deleted accounts still hold non-null PII
                    if has_delete_flag and pii_cols:
                        for flag_col in col_names:
                            low_f = flag_col.lower()
                            if low_f in ("is_deleted", "deleted"):
                                cnt = cur.execute(
                                    f'SELECT COUNT(*) FROM "{table}" WHERE "{flag_col}" = 1'
                                ).fetchone()[0]
                                if cnt > 0:
                                    orphan_deleted_notes.append(
                                        f"{rel_path}::{table} has {cnt} soft-deleted row(s) still retaining PII columns ({', '.join(sorted(pii_cols.keys()))})."
                                    )
                            elif low_f == "deleted_at":
                                cnt = cur.execute(
                                    f'SELECT COUNT(*) FROM "{table}" WHERE "{flag_col}" IS NOT NULL'
                                ).fetchone()[0]
                                if cnt > 0:
                                    orphan_deleted_notes.append(
                                        f"{rel_path}::{table} has {cnt} row(s) with deleted_at set still retaining PII."
                                    )

                    # Emit schema-level PII findings for columns without sampled values
                    for col, types in pii_cols.items():
                        for pt in types:
                            if not any(
                                f.location == f"{rel_path}::{table}.{col}" and f.pii_type == pt
                                for f in findings
                            ):
                                findings.append(
                                    PIIFinding(
                                        id=f"PII-SCH-{abs(hash(rel_path + table + col + pt.value)) % 10000}",
                                        pii_type=pt,
                                        source_kind="database",
                                        location=f"{rel_path}::{table}.{col}",
                                        matched_preview=f"column:{col}",
                                        confidence=0.88,
                                        validated=False,
                                        validation_method="db_column_schema",
                                        severity=severity_for(pt),
                                        context=f"Table {table} ({row_count} rows)",
                                    )
                                )

                    summaries.append(
                        DatabaseTableSummary(
                            db_path=rel_path,
                            table_name=table,
                            row_count=row_count,
                            pii_columns={k: sorted(p.value for p in v) for k, v in pii_cols.items()},
                            has_retention_column=has_retention,
                            has_deleted_flag=has_delete_flag,
                            unmasked_pii_rows=unmasked_rows,
                        )
                    )
            finally:
                conn.close()

    return db_count, findings, summaries, orphan_deleted_notes


def scan_log_files(root_dir: Path) -> tuple[int, list[PIIFinding], list[LeakFinding], list[dict]]:
    """Scan log files for leaked Indian PII (Aadhaar, PAN, phone, email, cards, UPI)."""
    log_count = 0
    pii_findings: list[PIIFinding] = []
    leak_findings: list[LeakFinding] = []
    log_flow_events: list[dict] = []

    for dirpath, dirnames, filenames in os.walk(root_dir):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            is_log = fpath.suffix.lower() in LOG_EXTENSIONS or (
                "log" in fname.lower() and fpath.suffix.lower() == ".txt"
            )
            if not is_log:
                continue
            try:
                text = fpath.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            log_count += 1
            rel_path = str(fpath.relative_to(root_dir)).replace("\\", "/")
            file_pii_types: set[str] = set()

            for idx, line in enumerate(text.splitlines(), start=1):
                hits = detect_pii_in_text(line)
                unmasked = [h for h in hits if not h.is_masked]
                for h in unmasked:
                    file_pii_types.add(h.pii_type.value)
                    loc = f"{rel_path}:{idx}"
                    pii_findings.append(
                        PIIFinding(
                            id=f"PII-LOG-{abs(hash(loc + h.pii_type.value)) % 10000}-{idx}",
                            pii_type=h.pii_type,
                            source_kind="log",
                            location=loc,
                            matched_preview=h.masked_preview,
                            confidence=h.confidence,
                            validated=h.validated,
                            validation_method=h.validation_method,
                            severity=h.severity,
                            is_masked=False,
                            context=f"Log exposure in {rel_path}",
                        )
                    )

                if unmasked:
                    ptypes = sorted({h.pii_type.value for h in unmasked})
                    sev = (
                        Severity.CRITICAL
                        if any(p in ("AADHAAR", "PAN", "BANK_CARD") for p in ptypes)
                        else Severity.HIGH
                    )
                    redacted_line = line.strip()
                    for h in unmasked:
                        redacted_line = redacted_line.replace(h.raw_value, h.masked_preview)
                    leak_findings.append(
                        LeakFinding(
                            id=f"LEAK-LOG-{abs(hash(rel_path)) % 10000}-{idx}",
                            leak_kind="log_file_exposure",
                            location=f"{rel_path}:{idx}",
                            sink=rel_path,
                            pii_types=ptypes,
                            snippet=redacted_line[:140],
                            severity=sev,
                            remediation="Configure structured log redaction/masking and purge unmasked historical logs.",
                            file_path=rel_path,
                            line_number=idx,
                            fix_example=(
                                f"1) Purge/rotate {rel_path} (line {idx} exposes {', '.join(ptypes)}).\n"
                                f"2) Add a logging redaction filter so {', '.join(ptypes)} values are masked before writing to disk."
                            ),
                        )
                    )

            if file_pii_types:
                log_flow_events.append(
                    {"sink": rel_path, "pii_fields": sorted(file_pii_types)}
                )

    return log_count, pii_findings, leak_findings, log_flow_events
