"""Sample Indian FinTech backend with deliberate DPDP compliance gaps for testing."""

import logging
import sqlite3

logger = logging.getLogger("paybharat")


class AnalyticsClient:
    def track(self, event: str, payload: dict) -> None:
        pass


class _RouterStub:
    def post(self, path: str):
        return lambda fn: fn


app = _RouterStub()
analytics = AnalyticsClient()


@app.post("/api/register")
def register_user(full_name: str, mobile_no: str, email: str, aadhaar_number: str, pan_number: str, address: str):
    """POST /api/register handler."""
    # Leak 1: printing raw Aadhaar and PAN directly to stdout
    print("User Aadhaar:", aadhaar_number, "PAN:", pan_number)

    # Leak 2: structured logger receiving phone and email
    logger.info(f"Onboarding customer mobile={mobile_no} email={email}")

    # Leak 3: sending personal data to external analytics without consent check
    analytics.track("user_kyc_submitted", {"phone": mobile_no, "email": email, "pan": pan_number})

    conn = sqlite3.connect("db/startup_users.db")
    conn.execute(
        "INSERT INTO users (full_name, mobile_no, email, aadhaar_number, pan_number, address, is_deleted) "
        "VALUES (?, ?, ?, ?, ?, ?, 0)",
        (full_name, mobile_no, email, aadhaar_number, pan_number, address),
    )
    conn.commit()
    conn.close()


def delete_account(user_id: int):
    """Soft-deletes user without purging PII (DPDP retention/erasure gap)."""
    conn = sqlite3.connect("db/startup_users.db")
    conn.execute("UPDATE users SET is_deleted = 1 WHERE id = ?", (user_id,))
    conn.commit()
    conn.close()
