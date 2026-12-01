"""Seed synthetic SQLite database and application log file for sample_startup_repo."""

from __future__ import annotations

import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT))

from dpdp_scanner.validators import verhoeff_generate_check_digit  # noqa: E402


def make_synthetic_aadhaar(prefix_11: str) -> str:
    return prefix_11 + verhoeff_generate_check_digit(prefix_11)


def main() -> None:
    db_path = Path(__file__).resolve().parent / "startup_users.db"
    if db_path.exists():
        db_path.unlink()

    aadhaar_1 = make_synthetic_aadhaar("23456789012")
    aadhaar_2 = make_synthetic_aadhaar("34567890123")

    conn = sqlite3.connect(db_path)
    conn.execute(
        """
        CREATE TABLE users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            full_name TEXT,
            mobile_no TEXT,
            email TEXT,
            aadhaar_number TEXT,
            pan_number TEXT,
            upi_id TEXT,
            address TEXT,
            is_deleted INTEGER DEFAULT 0
        )
        """
    )
    conn.execute(
        "INSERT INTO users (full_name, mobile_no, email, aadhaar_number, pan_number, upi_id, address, is_deleted) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (
            "Aarav Sharma",
            "+91 9876543210",
            "aarav.sharma@example.in",
            aadhaar_1,
            "ABCPA1234F",
            "aarav@okaxis",
            "12 MG Road, Indiranagar, Bengaluru 560038",
            0,
        ),
    )
    conn.execute(
        "INSERT INTO users (full_name, mobile_no, email, aadhaar_number, pan_number, upi_id, address, is_deleted) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (
            "Priya Verma",
            "9811223344",
            "priya.verma@example.in",
            aadhaar_2,
            "BGLPV5678K",
            "priya.v@ybl",
            "44 Link Road, Bandra West, Mumbai 400050",
            1,  # Soft-deleted account still retaining PII!
        ),
    )
    conn.commit()
    conn.close()

    log_path = Path(__file__).resolve().parent.parent / "logs" / "app.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_path.write_text(
        "\n".join(
            [
                f"2026-12-01 10:12:04 INFO POST /api/register user=aarav.sharma@example.in mobile=+91 9876543210 aadhaar={aadhaar_1} pan=ABCPA1234F",
                "2026-12-01 10:14:22 WARN Payment retry for upi=aarav@okaxis phone=9876543210",
                f"2026-12-01 10:18:09 DEBUG Account deletion requested for priya.verma@example.in aadhaar={aadhaar_2}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    print(f"Seeded {db_path} and {log_path}")


if __name__ == "__main__":
    main()
